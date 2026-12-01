"""本地模型庫檢查設定：讀取 rules/local_models.yaml 並展開路徑"""
import os
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

import yaml


def _rules_file() -> Path:
    return Path(__file__).resolve().parent.parent / "rules" / "local_models.yaml"


def load_model_config() -> Dict:
    """載入模型檢查規則（失敗時返回空結構，不影響其他掃描層）"""
    try:
        with open(_rules_file(), encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError):
        return {}
    return data


def _placeholders() -> Dict[str, str]:
    home = str(Path.home())
    return {
        "home": home,
        "localappdata": os.environ.get("LOCALAPPDATA", str(Path(home) / "AppData" / "Local")),
        "appdata": os.environ.get("APPDATA", str(Path(home) / "AppData" / "Roaming")),
        "tmp": tempfile.gettempdir(),
    }


def expand_path(template: str) -> Optional[Path]:
    """展開 {home} 等佔位符；格式錯誤返回 None"""
    try:
        raw = str(template).format(**_placeholders())
    except (KeyError, IndexError, ValueError):
        return None
    raw = os.path.expandvars(os.path.expanduser(raw))
    return Path(raw)


def configured_library_paths(config: Optional[Dict] = None) -> List[Path]:
    """規則檔中定義的默認模型庫路徑（只返回存在的目錄）"""
    cfg = config if config is not None else load_model_config()
    result: List[Path] = []
    seen = set()
    for item in cfg.get("library_paths", []) or []:
        path = expand_path(item)
        if path is None:
            continue
        try:
            key = str(path.resolve())
        except OSError:
            continue
        if key in seen or not path.is_dir():
            continue
        seen.add(key)
        result.append(path)
    return result


def configured_extensions(config: Optional[Dict] = None) -> List[str]:
    cfg = config if config is not None else load_model_config()
    exts = cfg.get("model_extensions") or [
        ".gguf", ".safetensors", ".pt", ".pth", ".ckpt", ".pkl", ".pickle",
        ".bin", ".onnx", ".h5", ".hdf5", ".keras", ".npz", ".npy", ".tflite",
        ".pb", ".mlmodel", ".ggml", ".ggmf", ".ggjt", ".ggla",
    ]
    return [e.lower() for e in exts]


def configured_template_files(config: Optional[Dict] = None) -> List[str]:
    cfg = config if config is not None else load_model_config()
    return cfg.get("template_files") or [
        "tokenizer_config.json", "chat_template.jinja", "*.jinja", "*.j2",
    ]


def template_rules(config: Optional[Dict] = None) -> List[Dict]:
    cfg = config if config is not None else load_model_config()
    rules = cfg.get("template_rules") or []
    return [r for r in rules if isinstance(r, dict) and r.get("pattern")]


def ioc_strings(config: Optional[Dict] = None) -> List[Dict]:
    cfg = config if config is not None else load_model_config()
    return [
        r for r in (cfg.get("ioc_strings") or [])
        if isinstance(r, dict) and r.get("value")
    ]


def environment_roots() -> List[Path]:
    """環境變數指定的模型目錄（HF_HOME / OLLAMA_MODELS 等）"""
    candidates: List[Path] = []
    hf_home = os.environ.get("HF_HOME")
    if hf_home:
        candidates.append(Path(hf_home) / "hub")
    hf_cache = os.environ.get("HUGGINGFACE_HUB_CACHE") or os.environ.get("TRANSFORMERS_CACHE")
    if hf_cache:
        candidates.append(Path(hf_cache))
    ollama_models = os.environ.get("OLLAMA_MODELS")
    if ollama_models:
        candidates.append(Path(ollama_models))
    return [p for p in candidates if p.is_dir()]
