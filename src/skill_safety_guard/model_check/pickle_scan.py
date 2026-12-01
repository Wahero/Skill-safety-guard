"""PyTorch / pickle 模型安全掃描（使用 stdlib pickletools，絕不反序列化）

PyTorch 的 .pt/.pth/.ckpt 與 Hugging Face 的 .bin 可能是 pickle，載入時
會執行 `__reduce__` 所指定的函數。攻擊者可在模型檢查點中放入
`os.system`、`subprocess.Popen` 等 global，形成「載入即 RCE」。

本模組只讀取 pickle opcode 串流（pickletools.genops），不呼叫 pickle.load。
"""
import io
import pickletools
import zipfile
from pathlib import Path
from typing import Dict, List, Tuple

from ..detectors.base import Finding

MAX_PICKLE_BYTES = 256 * 1024 * 1024
MAX_ZIP_ENTRY_BYTES = 64 * 1024 * 1024
MAX_OPS = 500_000
MAX_FINDINGS = 20

# 只要出現就值得懷疑的模組（正常模型檢查點不應引用）
INHERENTLY_DANGEROUS_MODULES = {
    "os", "posix", "nt", "subprocess", "sys", "importlib", "runpy",
    "socket", "shutil", "ctypes", "pty", "platform", "webbrowser",
    "urllib", "http", "ftplib", "smtplib", "pickle", "marshal",
    "multiprocessing",
}
# 這些模組本身常見於合法 pickle，只有搭配危險函數才標記
SAFE_ISH_MODULES = {"builtins", "__builtin__", "codecs", "types", "functools"}
DANGEROUS_FUNCS = {
    "system", "popen", "exec", "eval", "execfile", "compile", "spawn",
    "spawnl", "spawnle", "spawnv", "spawnve", "fork", "open", "read",
    "write", "remove", "unlink", "rmdir", "chmod", "chown", "kill",
    "import_module", "__import__", "getattr", "setattr", "apply", "load",
    "loads", "call", "run", "Popen", "check_output", "check_call", "check",
    "run_module", "run_path", "urlopen", "urlretrieve", "FunctionType",
    "CodeType",
}
_OBFUSCATION_MODULES = {"marshal", "codecs", "base64", "zlib", "pickle"}

_STRING_OPS = {
    "SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8",
    "SHORT_BINSTRING", "BINSTRING", "STRING",
}

_RULE_GLOBAL = {
    "id": "model-pickle-dangerous-global",
    "name": "pickle 檢查點引用危險全域函數",
    "severity": "critical",
    "confidence": "high",
    "description": (
        "pickle 的 GLOBAL/STACK_GLOBAL 指向 os.system、subprocess.Popen、"
        "builtins.eval 等函數。載入模型時 pickle 會自動呼叫它，形成任意代碼執行。"
    ),
    "remediation": "不要用 torch.load / pickle.load 載入。改用 safetensors，或在隔離環境中檢查。",
}
_RULE_GLOBAL_LOW = {
    "id": "model-pickle-suspicious-global",
    "name": "pickle 檢查點引用可疑模組",
    "severity": "high",
    "confidence": "medium",
    "description": "pickle 引用 shell / 序列化 / 動態匯入相關模組，可能為混淆的載入器。",
    "remediation": "人工檢查 pickle opcode，或改用 safetensors 格式。",
}
_RULE_MALFORMED = {
    "id": "model-pickle-malformed",
    "name": "pickle 串流無法解析",
    "severity": "medium",
    "confidence": "medium",
    "description": "pickle opcode 串流損壞或非標準，可能是截斷的下載或蓄意構造。",
    "remediation": "重新下載；確認檔案雜湊與來源。",
}
_RULE_TORCHSCRIPT = {
    "id": "model-torchscript-code",
    "name": "TorchScript 檢查點含可執行程式碼",
    "severity": "medium",
    "confidence": "medium",
    "description": (
        "TorchScript 封存內含 code/ 目錄。TorchScript 可呼叫自訂 operator，"
        "載入前應確認模型來源與 operator 清單。"
    ),
    "remediation": "在隔離環境載入；檢查 torch.jit 自訂 operator。",
}
_RULE_ZIP_TRAVERSAL = {
    "id": "model-archive-path-traversal",
    "name": "模型封存含路徑穿越項目",
    "severity": "high",
    "confidence": "high",
    "description": "ZIP/PyTorch 封存內的檔名含 ../ 或絕對路徑，解壓時可覆寫任意檔案。",
    "remediation": "不要解壓此封存；以 zipfile 逐項檢查後再處理。",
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


def _parse_global(arg) -> Tuple[str, str]:
    if not isinstance(arg, str):
        return "", ""
    parts = arg.replace("\r", "").split("\n")
    if len(parts) >= 2:
        return parts[0].strip(), parts[1].strip()
    return arg.strip(), ""


def _classify(module: str, name: str) -> str:
    root = module.split(".")[0]
    if root in INHERENTLY_DANGEROUS_MODULES:
        return "critical" if name in DANGEROUS_FUNCS else "high"
    if root in SAFE_ISH_MODULES and name in DANGEROUS_FUNCS:
        return "critical" if root in {"builtins", "__builtin__"} else "high"
    return ""


def scan_pickle_bytes(data: bytes, path: Path, label: str = "") -> Tuple[List[Finding], List[str]]:
    """掃描 pickle 位元組串流（不執行）"""
    findings: List[Finding] = []
    notes: List[str] = []
    strings: List[str] = []
    globals_found: List[Tuple[str, str, int]] = []
    has_reduce = False
    op_count = 0
    truncated = False

    try:
        for op, arg, pos in pickletools.genops(io.BytesIO(data)):
            op_count += 1
            if op_count > MAX_OPS:
                truncated = True
                break
            name = op.name
            if name in _STRING_OPS and isinstance(arg, str):
                strings.append(arg)
                if len(strings) > 64:
                    strings = strings[-64:]
            elif name in ("GLOBAL", "INST"):
                module, symbol = _parse_global(arg)
                if module:
                    globals_found.append((module, symbol, pos))
            elif name == "STACK_GLOBAL":
                if len(strings) >= 2:
                    globals_found.append((strings[-2], strings[-1], pos))
            elif name in ("REDUCE", "BUILD", "OBJ", "NEWOBJ", "NEWOBJ_EX"):
                has_reduce = True
    except (ValueError, EOFError, UnicodeDecodeError, IndexError, KeyError) as exc:
        findings.append(_make(_RULE_MALFORMED, path, f"pickle 解析失敗：{exc}"))
        return findings, notes

    if truncated:
        notes.append(f"pickle opcode 超過 {MAX_OPS:,}，只檢查前段")

    reported = set()
    root = f"{path}!{label}" if label else str(path)
    for module, symbol, pos in globals_found:
        classification = _classify(module, symbol)
        if not classification:
            continue
        key = (module, symbol)
        if key in reported:
            continue
        reported.add(key)
        if len(reported) > MAX_FINDINGS:
            notes.append("危險 global 過多，僅列出前 20 個")
            break
        detail = f"{root}：GLOBAL {module}.{symbol}" + ("（含 REDUCE/呼叫）" if has_reduce else "")
        if classification == "critical":
            findings.append(_make(_RULE_GLOBAL, path, detail))
        else:
            findings.append(_make(_RULE_GLOBAL_LOW, path, detail))

    # 混淆組合：marshal/codecs + 動態載入，且存在 REDUCE
    if has_reduce:
        roots = {m.split(".")[0] for m, _, _ in globals_found}
        if roots & _OBFUSCATION_MODULES and (roots & {"builtins", "__builtin__", "types", "importlib"}):
            findings.append(_make(
                _RULE_GLOBAL_LOW, path,
                f"{root}：marshal/codecs 與動態載入組合，含 REDUCE",
            ))

    return findings, notes


def scan_torch_archive(path: Path) -> Tuple[List[Finding], List[str]]:
    """掃描 PyTorch ZIP 封存內的 data.pkl（torch >= 1.6 格式）"""
    findings: List[Finding] = []
    notes: List[str] = []
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            for name in names:
                normalized = name.replace("\\", "/")
                if normalized.startswith("/") or ".." in normalized.split("/"):
                    findings.append(_make(_RULE_ZIP_TRAVERSAL, path, normalized))
            pickle_names = [
                n for n in names
                if n.endswith("/data.pkl") or n == "data.pkl"
                or n.endswith(".pkl") or n.endswith(".pickle")
            ]
            if not pickle_names:
                notes.append("ZIP 內沒有 data.pkl，可能不是 PyTorch 檢查點")
            for name in pickle_names[:20]:
                info = archive.getinfo(name)
                if info.file_size > MAX_ZIP_ENTRY_BYTES:
                    notes.append(f"{name} 超過 64 MiB，略過")
                    continue
                data = archive.read(name)
                sub_findings, sub_notes = scan_pickle_bytes(data, path, label=name)
                findings.extend(sub_findings)
                notes.extend(sub_notes)
            if any(n.startswith("code/") or "/code/" in n for n in names):
                findings.append(_make(_RULE_TORCHSCRIPT, path, "封存含 code/ 目錄"))
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        notes.append(f"ZIP 讀取失敗：{exc}")
    return findings, notes


def looks_like_pickle(path: Path, head: bytes) -> bool:
    if head[:1] == b"\x80" and len(head) > 1 and head[1] <= 5:
        return True
    if head[:2] in (b"(l", b"(d", b"(a", b"}q"):
        return True
    return path.suffix.lower() in {".pkl", ".pickle", ".joblib"} and head[:2] != b"PK"


def scan_pickle_file(path: Path) -> Tuple[List[Finding], List[str]]:
    """掃描 pickle 或 PyTorch ZIP 檔"""
    findings: List[Finding] = []
    notes: List[str] = []
    try:
        size = path.stat().st_size
        with open(path, "rb") as f:
            head = f.read(16)
        if head[:2] == b"PK":
            return scan_torch_archive(path)
        if size > MAX_PICKLE_BYTES:
            notes.append(f"檔案 {size / (1024 * 1024):.0f} MiB 超過 pickle 掃描上限，略過")
            return findings, notes
        with open(path, "rb") as f:
            data = f.read()
        findings, notes = scan_pickle_bytes(data, path)
    except OSError as exc:
        notes.append(f"讀取失敗：{exc}")
    return findings, notes
