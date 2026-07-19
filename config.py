import json
import os
from pathlib import Path
from typing import Optional, Any


DEFAULT_CONFIG = {
    "defaults": {
        "threads": 50,
        "timeout": 10.0,
        "retries": 2,
        "rate_limit": 0.0,
        "port_scan_threads": 200,
        "port_scan_timeout": 2.0,
        "wifi_interface": "",
        "wifi_timeout": 12.0,
        "db_path": "netw_pwn_results.db",
        "output_format": "json",
    }
}


def _config_paths() -> list:
    paths = []
    if os.name == "nt":
        paths.append(Path(os.environ.get("APPDATA", "~")) / "netw-pwn" / "config.json")
    else:
        paths.append(Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "netw-pwn" / "config.json")
    paths.append(Path(".netw-pwn.json"))
    return paths


def load_config(custom_path: Optional[str] = None) -> dict:
    config = dict(DEFAULT_CONFIG)

    if custom_path:
        paths = [Path(custom_path)]
    else:
        paths = _config_paths()

    for p in paths:
        p = Path(p).expanduser()
        if p.exists():
            try:
                with open(p, "r", encoding="utf-8") as f:
                    user = json.load(f)
                _deep_merge(config, user)
            except Exception:
                pass

    return config


def save_config(config: dict, custom_path: Optional[str] = None):
    if custom_path:
        p = Path(custom_path).expanduser()
    else:
        p = _config_paths()[0]
    p = Path(p).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2, ensure_ascii=False)


def _deep_merge(base: dict, override: dict):
    for k, v in override.items():
        if k in base and isinstance(base[k], dict) and isinstance(v, dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v


def get_default(key: str, fallback: Any = None) -> Any:
    cfg = load_config()
    return cfg.get("defaults", {}).get(key, fallback)
