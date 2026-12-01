"""本地模型庫探索：LM Studio / Hugging Face / Ollama / Jan / GPT4All ...

只做檔案列舉，不開啟大型權重檔（掃描階段只讀標頭與尾端）。
"""
import os
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set

from .config import (
    configured_extensions,
    configured_library_paths,
    configured_template_files,
    environment_roots,
)

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".pytest_cache",
    ".locks", ".cache", ".trash", "venv", ".venv",
}


@dataclass
class DiscoveryResult:
    roots: List[Path] = field(default_factory=list)
    model_files: List[Path] = field(default_factory=list)
    model_dirs: List[Path] = field(default_factory=list)
    sidecars: List[Path] = field(default_factory=list)
    ollama_roots: List[Path] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    truncated: bool = False


def resolve_roots(user_paths: Optional[List[str]] = None) -> List[Path]:
    """合併使用者指定、環境變數與規則檔默認路徑（去重、只保留存在的目錄）"""
    candidates: List[Path] = []
    if user_paths:
        candidates.extend(Path(p).expanduser() for p in user_paths)
    else:
        candidates.extend(configured_library_paths())
        candidates.extend(environment_roots())
    roots: List[Path] = []
    seen: Set[str] = set()
    for path in candidates:
        try:
            if not path.exists() or not path.is_dir():
                continue
            key = str(path.resolve())
        except OSError:
            continue
        if key in seen:
            continue
        seen.add(key)
        roots.append(path)
    return roots


def sniff_kind(path: Path) -> str:
    """依魔數與副檔名判斷模型類別"""
    suffix = path.suffix.lower()
    try:
        with open(path, "rb") as f:
            head = f.read(9)
            f.seek(0)
            size = path.stat().st_size
            header_len = struct.unpack("<Q", head[:8])[0] if len(head) >= 8 else 0
    except OSError:
        return "unknown"

    if head[:4] == b"GGUF":
        return "gguf"
    if suffix == ".gguf":
        return "gguf"
    if suffix == ".safetensors":
        return "safetensors"
    if head[:1] == b"\x80" and len(head) > 1 and head[1] <= 5:
        return "pickle"
    if head[:2] == b"PK":
        return "zip"
    if suffix in {".pkl", ".pickle", ".joblib"}:
        return "pickle"
    if suffix in {".pt", ".pth"}:
        return "pickle"
    if suffix == ".ckpt":
        # PyTorch 新格式是 ZIP（上面已處理）；舊格式是 pickle。
        # TensorFlow 的 .ckpt 是二進位權重，交給通用掃描器。
        if head[:2] in (b"(l", b"(d", b"(a", b"}q"):
            return "pickle"
        from .generic import detect_format
        kind, _ = detect_format(path)
        return "pickle" if kind == "pickle" else "bin"
    if suffix == ".bin":
        if header_len and 0 < header_len < max(size, 1) and head[8:9] == b"{":
            return "safetensors"
        # legacy ggml 或一般二進位權重，交給通用掃描器
        from .generic import detect_format
        kind, _ = detect_format(path)
        return "bin" if kind == "binary" else kind

    # ONNX / HDF5 / TFLite / NPY / tar / legacy GGML / 其他二進位
    from .generic import detect_format
    kind, _ = detect_format(path)
    if kind == "binary":
        return "unknown"
    return kind


def _is_ollama(root: Path) -> bool:
    return (root / "blobs").is_dir() and (root / "manifests").is_dir()


def discover(
    user_paths: Optional[List[str]] = None,
    max_files: int = 2000,
    max_depth: int = 12,
    extra_extensions: Optional[List[str]] = None,
) -> DiscoveryResult:
    """列舉所有模型檔與同目錄模板檔"""
    result = DiscoveryResult()
    result.roots = resolve_roots(user_paths)
    extensions = set(configured_extensions())
    if extra_extensions:
        for ext in extra_extensions:
            ext = ext.lower()
            extensions.add(ext if ext.startswith(".") else "." + ext)
    compound_extensions = [e for e in extensions if e.count(".") >= 2]
    template_patterns = configured_template_files()
    seen_files: Set[str] = set()
    seen_dirs: Set[str] = set()
    seen_sidecars: Set[str] = set()

    def add_sidecars(directory: Path) -> None:
        for pattern in template_patterns:
            for candidate in directory.glob(pattern):
                if not candidate.is_file():
                    continue
                try:
                    key = str(candidate.resolve())
                except OSError:
                    continue
                if key in seen_sidecars:
                    continue
                seen_sidecars.add(key)
                result.sidecars.append(candidate)

    for root in result.roots:
        if _is_ollama(root):
            result.ollama_roots.append(root)
            continue
        root_depth = len(root.parts)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            current = Path(dirpath)
            depth = len(current.parts) - root_depth
            if depth >= max_depth:
                dirnames[:] = []
                continue
            dirnames[:] = [
                d for d in dirnames
                if d not in SKIP_DIRS and not d.startswith(".")
            ]
            for filename in filenames:
                path = current / filename
                suffix = path.suffix.lower()
                if suffix not in extensions and not any(
                    filename.lower().endswith(ext) for ext in compound_extensions
                ):
                    continue
                try:
                    if not path.is_file():
                        continue
                    key = str(path.resolve())
                except OSError:
                    continue
                if key in seen_files:
                    continue
                if len(result.model_files) >= max_files:
                    result.truncated = True
                    break
                seen_files.add(key)
                result.model_files.append(path)
                dir_key = str(current.resolve())
                if dir_key not in seen_dirs:
                    seen_dirs.add(dir_key)
                    result.model_dirs.append(current)
                    add_sidecars(current)
            if result.truncated:
                break
        if result.truncated:
            result.notes.append(f"模型檔超過 {max_files} 個上限，只掃描前 {max_files} 個")
            break

    # Ollama 的 manifest 也算模型目錄，讓模板掃描能涵蓋
    for root in result.ollama_roots:
        result.notes.append(f"Ollama 模型庫：{root}")
    result.model_files.sort(key=lambda p: str(p).lower())
    result.sidecars.sort(key=lambda p: str(p).lower())
    return result


def type_counts(paths: List[Path]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for path in paths:
        kind = sniff_kind(path)
        counts[kind] = counts.get(kind, 0) + 1
    return counts
