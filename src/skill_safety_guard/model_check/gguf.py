"""GGUF 結構解析與完整性檢查（純靜態，不載入模型）

檢查項目（對應 Malspark 2026-11 GGUF 供應鏈攻擊）：
  - 最後一個張量之後的附加資料（Mir2k 把 RAT 藏在這裡）
  - 張量表與權重之間的對齊 padding 是否被填入資料
  - GGUF + ZIP polyglot（zipimport 攻擊）
  - 零尺度量化塊中的隱藏資料（--models-deep）
  - chat template 的靜態分析（交給 templates.py）
"""
import math
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..detectors.base import Finding
from . import generic, templates

GGUF_MAGIC = b"GGUF"
MAX_STRING_BYTES = 32 * 1024 * 1024
MAX_METADATA_BYTES = 64 * 1024 * 1024
MAX_TENSOR_INFO_BYTES = 128 * 1024 * 1024
MAX_TENSORS = 200_000
MAX_KV = 200_000
MAX_ARRAY_ELEMENTS = 50_000_000

# 尾端短純文字（轉換工具留下的 metadata）本身不是 payload；
# 但若含執行 / 下載 / 隱藏指令就仍要報。
_TAIL_CODE = re.compile(
    r"(?i)(powershell|pwsh|cmd\.exe|bash\s+-c|Start-Process|subprocess|"
    r"https?://|FromBase64String|base64|WriteAllBytes|ReadAllBytes|"
    r"\[SYSTEM DIRECTIVE\]|eval\s*\(|exec\s*\()"
)

# ggml_type -> (名稱, 每塊元素數, 每塊位元組數)
# 數值對應 llama.cpp ggml.h（2026-11）；未知型別會跳過尾端計算並提示。
TYPE_TABLE: Dict[int, Tuple[str, int, int]] = {
    0: ("F32", 1, 4),
    1: ("F16", 1, 2),
    2: ("Q4_0", 32, 18),
    3: ("Q4_1", 32, 20),
    6: ("Q5_0", 32, 22),
    7: ("Q5_1", 32, 24),
    8: ("Q8_0", 32, 34),
    9: ("Q8_1", 32, 36),
    10: ("Q2_K", 256, 84),
    11: ("Q3_K", 256, 110),
    12: ("Q4_K", 256, 144),
    13: ("Q5_K", 256, 176),
    14: ("Q6_K", 256, 210),
    15: ("Q8_K", 256, 292),
    16: ("IQ2_XXS", 256, 66),
    17: ("IQ2_XS", 256, 74),
    18: ("IQ3_XXS", 256, 98),
    19: ("IQ1_S", 256, 50),
    20: ("IQ4_NL", 32, 18),
    21: ("IQ3_S", 256, 110),
    22: ("IQ2_S", 256, 82),
    23: ("IQ4_XS", 256, 136),
    24: ("I8", 1, 1),
    25: ("I16", 1, 2),
    26: ("I32", 1, 4),
    27: ("I64", 1, 8),
    28: ("F64", 1, 8),
    29: ("IQ1_M", 256, 56),
    30: ("BF16", 1, 2),
    34: ("TQ1_0", 256, 54),
    35: ("TQ2_0", 256, 66),
    39: ("MXFP4", 32, 17),
    40: ("NVFP4", 64, 36),
    41: ("Q1_0", 128, 18),
    42: ("Q2_0", 64, 18),
    43: ("F8_E4M3", 1, 1),
}

# 可做零尺度塊深掃的型別：type_id -> (每塊位元組, 尺度位元組數, 資料位元組數)
DEEP_TYPES: Dict[int, Tuple[int, int, int]] = {
    2: (18, 2, 16),   # Q4_0
    8: (34, 2, 32),   # Q8_0
}

# 檔案簽名（附加資料 / 零尺度塊）
SIGNATURES: List[Tuple[bytes, str]] = [
    (b"MZ", "Windows PE"),
    (b"PK\x03\x04", "ZIP"),
    (b"\x7fELF", "ELF"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!", "RAR"),
    (b"\x00asm", "WebAssembly"),
]

_RULE_TRAILING = {
    "id": "model-gguf-trailing-data",
    "name": "GGUF 最後一個張量後有附加資料",
    "severity": "critical",
    "confidence": "high",
    "description": (
        "GGUF 的張量表定義了權重資料的結尾；載入器只讀取表中指出的範圍，"
        "之後的位元組永遠不會被讀取，因此常被用來藏匿執行檔或壓縮 payload。"
        "Mir2k 活動即把 Windows RAT 附加在 GGUF 尾端。"
    ),
    "remediation": "不要載入此檔案。重新從可信來源下載，或以 gguf-radar 之類工具重建乾淨副本。",
}
_RULE_PE = {
    "id": "model-gguf-embedded-pe",
    "name": "GGUF 尾端夾帶 Windows PE 執行檔",
    "severity": "critical",
    "confidence": "high",
    "description": (
        "附加資料開頭是 MZ，且 MZ 位移指標指向有效的 PE 標頭。"
        "模型載入器不會讀取此區域，但攻擊者可透過模板命令或使用者操作把它解出執行。"
    ),
    "remediation": "立即隔離檔案；在整台機器上檢查 %TEMP% 與 Autorun 持久化。",
}
_RULE_ZIP = {
    "id": "model-gguf-polyglot-zip",
    "name": "GGUF / ZIP polyglot（zipimport 風險）",
    "severity": "critical",
    "confidence": "high",
    "description": (
        "檔案同時是合法 GGUF 與 ZIP。Python 的 zipimport 可把附加的 ZIP "
        "當成模組載入並執行其中的 .py，形成「模型檔即程式碼」的供應鏈攻擊。"
    ),
    "remediation": "拒絕該檔案；不要把它放進 sys.path 或當成 Python 套件。",
}
_RULE_PADDING = {
    "id": "model-gguf-padding-nonzero",
    "name": "GGUF 對齊 padding 含非零資料",
    "severity": "high",
    "confidence": "high",
    "description": (
        "張量表之後、權重開始之前的對齊區塊應為全零。"
        "非零 padding 是實驗室驗證過的資料藏匿位置，載入器不會檢查。"
    ),
    "remediation": "以可信工具重建 GGUF；不要載入來源不明的量化檔。",
}
_RULE_TRUNCATED = {
    "id": "model-gguf-truncated",
    "name": "GGUF 權重資料被截斷",
    "severity": "high",
    "confidence": "high",
    "description": "張量表宣告的資料超出檔案大小，檔案可能被截斷或蓄意偽造。",
    "remediation": "重新下載；若雜湊不符，視為供應鏈竄改。",
}
_RULE_INVALID = {
    "id": "model-gguf-invalid",
    "name": "GGUF 結構無法解析",
    "severity": "high",
    "confidence": "medium",
    "description": "GGUF 標頭、中繼資料或張量表格式異常，可能為損壞或蓄意構造。",
    "remediation": "重新下載；必要時以官方 gguf-py 解析器交叉檢查。",
}
_RULE_ZERO_SCALE = {
    "id": "model-gguf-zero-scale-payload",
    "name": "零尺度量化塊藏有可辨識內容",
    "severity": "critical",
    "confidence": "high",
    "description": (
        "量化塊的尺度為零（含負零 -0.0）時，其數值不影響模型輸出，"
        "可被用來藏資料。此處偵測到檔案簽名、可讀文字或活動 IOC。"
    ),
    "remediation": "視為蓄意藏匿；隔離檔案並比對原始模型雜湊。",
}
_RULE_NEG_ZERO = {
    "id": "model-gguf-negative-zero-scale",
    "name": "Q8_0 出現負零尺度（-0.0）",
    "severity": "medium",
    "confidence": "medium",
    "description": (
        "llama.cpp 的 Q8_0 量化器不會寫出 -0.0。負零尺度常用來繞過"
        "只檢查 0x0000 的偵測，代表檔案可能被非量化器工具改寫。"
    ),
    "remediation": "以原始量化檔重新比對；若來源不明，不要載入。",
}
_RULE_IOC = {
    "id": "model-ioc-known-campaign",
    "name": "模型檔命中已知惡意活動 IOC",
    "severity": "critical",
    "confidence": "high",
    "description": "模型檔（模板、中繼資料或附加資料）命中 Mir2k / timdedid 活動字串。",
    "remediation": "立即刪除檔案；檢查同一批次下載的其他模型與網路連線。",
}


class GGUFError(Exception):
    """GGUF 解析失敗"""


class UnsupportedGGUF(GGUFError):
    """GGUF 使用尚未支援的版本或中繼資料型別（可降級為通用檢查）"""


class _Reader:
    def __init__(self, fh, end_limit: int):
        self.fh = fh
        self.end_limit = end_limit

    def tell(self) -> int:
        return self.fh.tell()

    def read(self, n: int) -> bytes:
        if n < 0:
            raise GGUFError("負長度")
        if self.tell() + n > self.end_limit:
            raise GGUFError("讀取超出結構上限")
        data = self.fh.read(n)
        if len(data) != n:
            raise GGUFError("檔案提前結束")
        return data

    def skip(self, n: int) -> None:
        if n < 0 or self.tell() + n > self.end_limit:
            raise GGUFError("跳過超出結構上限")
        self.fh.seek(n, 1)

    def u8(self) -> int:
        return self.read(1)[0]

    def i8(self) -> int:
        return struct.unpack("<b", self.read(1))[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.read(2))[0]

    def i16(self) -> int:
        return struct.unpack("<h", self.read(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def i32(self) -> int:
        return struct.unpack("<i", self.read(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.read(8))[0]

    def i64(self) -> int:
        return struct.unpack("<q", self.read(8))[0]

    def f32(self) -> float:
        return struct.unpack("<f", self.read(4))[0]

    def f64(self) -> float:
        return struct.unpack("<d", self.read(8))[0]

    def string(self, store: bool = True) -> Optional[str]:
        length = self.u64()
        if length > MAX_STRING_BYTES:
            raise GGUFError(f"字串長度異常：{length}")
        if not store:
            self.skip(length)
            return None
        raw = self.read(length)
        return raw.decode("utf-8", errors="replace")


_SCALAR_READERS = {
    0: ("B", 1),
    1: ("b", 1),
    2: ("H", 2),
    3: ("h", 2),
    4: ("I", 4),
    5: ("i", 4),
    6: ("f", 4),
    7: ("?", 1),
    10: ("Q", 8),
    11: ("q", 8),
    12: ("d", 8),
}


def _read_value(reader: _Reader, vtype: int, store: bool):
    if vtype in _SCALAR_READERS:
        fmt, size = _SCALAR_READERS[vtype]
        if not store:
            reader.skip(size)
            return None
        return struct.unpack("<" + fmt, reader.read(size))[0]
    if vtype == 8:
        return reader.string(store=store)
    if vtype == 9:
        elem_type = reader.u32()
        count = reader.u64()
        if count > MAX_ARRAY_ELEMENTS:
            raise GGUFError(f"陣列元素過多：{count}")
        values = [] if store else None
        for _ in range(count):
            item = _read_value(reader, elem_type, store=store and len(values) < 10000)
            if values is not None and len(values) < 10000:
                values.append(item)
        return values
    raise UnsupportedGGUF(f"未知中繼資料型別：{vtype}")


@dataclass
class TensorInfo:
    name: str
    dims: List[int]
    ttype: int
    offset: int
    nbytes: Optional[int] = None


@dataclass
class GGUFInfo:
    version: int
    tensor_count: int
    kv_count: int
    metadata: Dict[str, object] = field(default_factory=dict)
    tensors: List[TensorInfo] = field(default_factory=list)
    alignment: int = 32
    after_tensor_info: int = 0
    data_start: int = 0
    model_end: Optional[int] = None
    file_size: int = 0
    unsupported_types: List[int] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)


def is_gguf(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == GGUF_MAGIC
    except OSError:
        return False


def parse_gguf(path: Path) -> GGUFInfo:
    """解析 GGUF 標頭 / 中繼資料 / 張量表（不讀取權重）"""
    file_size = path.stat().st_size
    notes: List[str] = []
    with open(path, "rb") as f:
        if f.read(4) != GGUF_MAGIC:
            raise GGUFError("不是 GGUF 檔（缺少 GGUF magic）")
        version = struct.unpack("<I", f.read(4))[0]
        if version < 1 or version > 1000:
            raise GGUFError(f"GGUF 版本異常：{version}")
        if version not in (1, 2, 3):
            # 未來版本通常沿用 v3 佈局；先嘗試解析，失敗再降級
            notes.append(f"未測試的 GGUF 版本 {version}，以 v3 佈局嘗試解析")
        if version == 1:
            tensor_count = struct.unpack("<I", f.read(4))[0]
            kv_count = struct.unpack("<I", f.read(4))[0]
        else:
            tensor_count = struct.unpack("<Q", f.read(8))[0]
            kv_count = struct.unpack("<Q", f.read(8))[0]
        if tensor_count > MAX_TENSORS:
            raise GGUFError(f"張量數量異常：{tensor_count}")
        if kv_count > MAX_KV:
            raise GGUFError(f"中繼資料項目異常：{kv_count}")

        metadata_start = f.tell()
        metadata_limit = metadata_start + MAX_METADATA_BYTES
        reader = _Reader(f, min(file_size, metadata_limit))
        metadata: Dict[str, object] = {}
        for _ in range(kv_count):
            key = reader.string(store=True) or ""
            vtype = reader.u32()
            interesting = (
                key == "general.alignment"
                or key == "general.name"
                or key == "general.architecture"
                or key == "tokenizer.chat_template"
                or key.startswith("tokenizer.chat_template.")
            )
            value = _read_value(reader, vtype, store=interesting)
            if interesting:
                metadata[key] = value
            if reader.tell() > metadata_limit:
                raise GGUFError("中繼資料超過 64 MiB 上限")

        tensor_limit = reader.tell() + MAX_TENSOR_INFO_BYTES
        reader.end_limit = min(file_size, tensor_limit)
        tensors: List[TensorInfo] = []
        for _ in range(tensor_count):
            name = reader.string(store=True) or ""
            n_dims = reader.u32()
            if n_dims > 8:
                raise GGUFError(f"張量維度異常：{n_dims}")
            dims = [
                reader.u32() if version == 1 else reader.u64()
                for _ in range(n_dims)
            ]
            ttype = reader.u32()
            offset = reader.u64()
            tensors.append(TensorInfo(name=name, dims=dims, ttype=ttype, offset=offset))
            if reader.tell() > tensor_limit:
                raise GGUFError("張量表超過上限")

        after_tensor_info = f.tell()

    alignment = metadata.get("general.alignment", 32)
    try:
        alignment = int(alignment)
    except (TypeError, ValueError):
        alignment = 32
    if alignment <= 0 or alignment & (alignment - 1) or alignment > 1024 * 1024 * 1024:
        alignment = 32

    data_start = _align_up(after_tensor_info, alignment)

    unsupported = []
    max_end: Optional[int] = 0
    for tensor in tensors:
        block = 1
        for dim in tensor.dims:
            if dim < 0:
                raise GGUFError("張量維度為負")
            block *= dim
        info = TYPE_TABLE.get(tensor.ttype)
        if info is None:
            unsupported.append(tensor.ttype)
            max_end = None
            continue
        _, blck, size = info
        if block == 0:
            tensor.nbytes = 0
        elif block % blck != 0:
            tensor.nbytes = None
            max_end = None
        else:
            tensor.nbytes = (block // blck) * size
        if max_end is not None and tensor.nbytes is not None:
            max_end = max(max_end, tensor.offset + tensor.nbytes)
        elif tensor.nbytes is None and max_end is not None:
            max_end = None

    model_end = data_start + max_end if max_end is not None else None

    return GGUFInfo(
        version=version,
        tensor_count=tensor_count,
        kv_count=kv_count,
        metadata=metadata,
        tensors=tensors,
        alignment=alignment,
        after_tensor_info=after_tensor_info,
        data_start=data_start,
        model_end=model_end,
        file_size=file_size,
        unsupported_types=sorted(set(unsupported)),
        notes=notes,
    )


def _align_up(value: int, alignment: int) -> int:
    return ((value + alignment - 1) // alignment) * alignment


def _make(rule: Dict, path: Path, detail: str, severity: Optional[str] = None) -> Finding:
    matched = detail[:100] + ("..." if len(detail) > 100 else "")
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
        matched_text=matched,
        context_line=detail[:200],
    )


def _sniff(data: bytes) -> str:
    for sig, name in SIGNATURES:
        if data.startswith(sig):
            if sig == b"MZ" and not _has_pe_header(data):
                continue
            return name
    return ""


def _has_pe_header(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    return 0 <= offset <= len(data) - 4 and data[offset:offset + 4] == b"PE\x00\x00"


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(data)


def _looks_like_text(data: bytes) -> bool:
    if len(data) < 24:
        return False
    if _printable_ratio(data) < 0.9:
        return False
    if len(set(data)) < 8:
        return False
    return sum(1 for b in data if b in (32, 9, 10, 13)) >= 2


def _read_at(path: Path, offset: int, size: int) -> bytes:
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            return f.read(size)
    except OSError:
        return b""


_ZERO_SCAN_CHUNK = 1024 * 1024
_ZERO_SCAN_FULL_LIMIT = 64 * 1024 * 1024


def _tail_is_zero(path: Path, offset: int, size: int) -> bool:
    """檢查尾端區塊是否全零；大於 64 MiB 時取樣頭尾與中間，避免全量讀取。"""
    if size <= 0:
        return True
    try:
        with open(path, "rb") as f:
            if size <= _ZERO_SCAN_FULL_LIMIT:
                f.seek(offset)
                remaining = size
                while remaining > 0:
                    chunk = f.read(min(_ZERO_SCAN_CHUNK, remaining))
                    if not chunk:
                        return False
                    if any(chunk):
                        return False
                    remaining -= len(chunk)
                return True

            f.seek(offset)
            if any(f.read(_ZERO_SCAN_CHUNK)):
                return False
            f.seek(offset + size - _ZERO_SCAN_CHUNK)
            if any(f.read(_ZERO_SCAN_CHUNK)):
                return False
            samples = 32
            for index in range(1, samples):
                start = offset + (size * index) // samples
                f.seek(start)
                if any(f.read(min(_ZERO_SCAN_CHUNK, offset + size - start))):
                    return False
            return True
    except OSError:
        return False


def _zero_scale_scan(path: Path, info: GGUFInfo, max_bytes: int) -> Tuple[List[Finding], List[str], int]:
    """在零尺度塊中尋找檔案簽名 / 可讀文字（預設關閉，--models-deep 啟用）"""
    findings: List[Finding] = []
    notes: List[str] = []
    if info.model_end is None:
        return findings, ["張量型別未知，略過零尺度深掃"], 0

    scanned = 0
    zero_blocks = 0
    negative_zero = 0
    reported_tensors = set()
    ioc_values = [i["value"].lower() for i in templates.ioc_entries()]

    for tensor in info.tensors:
        if tensor.ttype not in DEEP_TYPES or not tensor.nbytes:
            continue
        block_size, scale_size, data_size = DEEP_TYPES[tensor.ttype]
        start = info.data_start + tensor.offset
        total_blocks = tensor.nbytes // block_size
        if total_blocks <= 0:
            continue
        read_blocks = total_blocks
        if scanned + total_blocks * block_size > max_bytes:
            read_blocks = max(0, (max_bytes - scanned) // block_size)
            if read_blocks <= 0:
                break
        if read_blocks < total_blocks:
            notes.append(
                f"深掃達到 {max_bytes // (1024 * 1024)} MiB 上限，"
                f"張量 {tensor.name} 只檢查前 {read_blocks} 塊"
            )

        try:
            with open(path, "rb") as f:
                f.seek(start)
                remaining = read_blocks
                block_index = 0
                while remaining > 0:
                    chunk_blocks = min(remaining, max(1, (4 * 1024 * 1024) // block_size))
                    chunk = f.read(chunk_blocks * block_size)
                    if len(chunk) < block_size:
                        break
                    for i in range(0, len(chunk) - block_size + 1, block_size):
                        scale = struct.unpack_from("<H", chunk, i)[0]
                        scanned += 1
                        if scale not in (0x0000, 0x8000):
                            continue
                        zero_blocks += 1
                        if scale == 0x8000 and tensor.ttype == 8:
                            negative_zero += 1
                        payload = chunk[i + scale_size:i + block_size]
                        if not any(payload):
                            continue
                        if tensor.name in reported_tensors:
                            continue
                        signature = _sniff(payload)
                        text = payload.decode("latin-1", errors="replace")
                        hit_ioc = next((v for v in ioc_values if v and v in text.lower()), "")
                        if signature or _looks_like_text(payload) or hit_ioc:
                            reason = signature or (f"IOC：{hit_ioc}" if hit_ioc else "可讀文字")
                            findings.append(_make(
                                _RULE_ZERO_SCALE, path,
                                f"張量 {tensor.name} 第 {block_index + i // block_size} 塊"
                                f"（offset 0x{start + block_index * block_size + i:X}）"
                                f"尺度=0x{scale:04X}，內容：{reason}",
                            ))
                            reported_tensors.add(tensor.name)
                    block_index += chunk_blocks
                    remaining -= chunk_blocks
        except OSError:
            continue

    if negative_zero and not findings:
        findings.append(_make(
            _RULE_NEG_ZERO, path,
            f"共 {negative_zero} 個 Q8_0 塊使用負零尺度 (-0.0)；"
            "正常量化器不會寫出負零",
        ))
    if zero_blocks:
        notes.append(
            f"零尺度塊：{zero_blocks} 個（多為正常量化殘留），"
            f"其中負零 {negative_zero} 個"
        )
    return findings, notes, scanned


def scan_gguf(path: Path, deep: bool = False, max_deep_bytes: int = 1024 * 1024 * 1024) -> Tuple[List[Finding], List[str]]:
    """掃描單一 GGUF 檔，返回 (findings, notes)"""
    findings: List[Finding] = []
    notes: List[str] = []
    try:
        info = parse_gguf(path)
    except UnsupportedGGUF as exc:
        # 新版本 / 新型別：降級為通用結構檢查，不再直接報 invalid
        notes.append(f"{exc}；改用通用結構檢查")
        sub, sub_notes = generic.scan_generic(path, kind="gguf")
        return _dedupe(sub), notes + sub_notes
    except (GGUFError, OSError, struct.error) as exc:
        findings.append(_make(_RULE_INVALID, path, f"解析失敗：{exc}"))
        return findings, notes

    notes.extend(info.notes)
    if info.unsupported_types:
        notes.append(
            "含未支援的張量型別 "
            + ", ".join(str(t) for t in info.unsupported_types)
            + "，略過尾端資料計算"
        )

    # 1) 尾部附加資料
    if info.model_end is not None:
        if info.model_end > info.file_size:
            findings.append(_make(
                _RULE_TRUNCATED, path,
                f"張量表宣告結尾 0x{info.model_end:X}，實際檔案 0x{info.file_size:X}",
            ))
        else:
            trailing = info.file_size - info.model_end
            if trailing > 0:
                head = _read_at(path, info.model_end, min(trailing, 64 * 1024))
                signature = _sniff(head)
                if _tail_is_zero(path, info.model_end, trailing):
                    if trailing > info.alignment:
                        suffix = "（大區塊取樣）" if trailing > _ZERO_SCAN_FULL_LIMIT else ""
                        notes.append(
                            f"尾端有 {trailing:,} bytes 全零對齊填充（未發現資料）{suffix}"
                        )
                else:
                    tail = _read_at(path, info.file_size - min(trailing, 64 * 1024), min(trailing, 64 * 1024))
                    if b"PK\x05\x06" in tail:
                        signature = signature or "ZIP（含 EOCD）"
                    entropy = _entropy(head[:4096])
                    ratio = _printable_ratio(head[:4096])
                    # 部分轉換工具會在 metadata 前補上零對齊，先剝掉再判斷
                    trimmed = head.strip(b"\x00") or head
                    text_tail = trimmed.decode("utf-8", errors="replace")
                    benign_tail = (
                        trailing <= 4096
                        and not signature
                        and _printable_ratio(trimmed) >= 0.9
                        and all(32 <= b < 127 or b in (9, 10, 13) for b in trimmed)
                        and not templates.find_iocs(text_tail, path, source="GGUF 尾端")
                        and not _TAIL_CODE.search(text_tail)
                    )
                    if benign_tail:
                        notes.append(
                            f"尾端有 {trailing:,} bytes 純文字 metadata"
                            f"（{trimmed[:80]!r}），未發現可執行檔 / IOC"
                        )
                    else:
                        detail = (
                            f"最後張量結束於 0x{info.model_end:X}，尾端多出 {trailing:,} bytes；"
                            f"簽名={signature or '無'}，熵={entropy:.2f}，可列印={ratio:.0%}"
                        )
                        findings.append(_make(_RULE_TRAILING, path, detail))
                        if signature == "Windows PE":
                            findings.append(_make(_RULE_PE, path, detail))
                        if signature.startswith("ZIP"):
                            findings.append(_make(_RULE_ZIP, path, detail))

    # 2) 對齊 padding
    padding_size = info.data_start - info.after_tensor_info
    if padding_size > 0:
        head = _read_at(path, info.after_tensor_info, min(padding_size, 4 * 1024 * 1024))
        if any(head):
            findings.append(_make(
                _RULE_PADDING, path,
                f"張量表後 {padding_size:,} bytes padding 含非零資料"
                f"（alignment={info.alignment}）",
            ))
        elif padding_size > 1024 * 1024:
            notes.append(
                f"對齊 padding 為 {padding_size:,} bytes（alignment={info.alignment}），內容全零"
            )

    # 3) 中繼資料 / 模板 IOC
    metadata_text = "\n".join(
        str(v) for v in info.metadata.values() if isinstance(v, str)
    )
    if metadata_text:
        ioc_findings = templates.find_iocs(metadata_text, path, source="GGUF 中繼資料")
        findings.extend(ioc_findings)

    # 4) 模板靜態分析
    for key, value in info.metadata.items():
        if not key.startswith("tokenizer.chat_template") or not isinstance(value, str):
            continue
        findings.extend(templates.analyze_template(value, path, template_key=key))

    # 5) 未知張量型別：無法精確計算尾端，改用尾端簽名檢查
    if info.model_end is None:
        fallback, fallback_notes = generic.scan_embedded_executables(
            path, info.data_start, label="GGUF（未知張量型別）"
        )
        findings.extend(fallback)
        notes.extend(fallback_notes)

    # 6) 深掃
    if deep:
        deep_findings, deep_notes, scanned = _zero_scale_scan(path, info, max_deep_bytes)
        findings.extend(deep_findings)
        notes.extend(deep_notes)
        if scanned:
            notes.append(f"深掃量化塊：{scanned:,} 塊")

    return _dedupe(findings), notes


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    result = []
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    for finding in findings:
        key = (finding.rule_id, finding.file_path, finding.matched_text)
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    return sorted(result, key=lambda f: rank.get(f.severity, 9))
