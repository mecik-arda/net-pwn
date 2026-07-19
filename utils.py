import json
import csv
import time
import os
from pathlib import Path
from typing import List, Tuple, Optional, Dict, Any
from dataclasses import dataclass, asdict
from collections import Counter

from rich.console import Console
from rich.theme import Theme
from rich.style import Style
from rich.text import Text
import pyfiglet


CYBERPUNK_THEME = Theme({
    "neon": "bright_green",
    "cyan": "bright_cyan",
    "magenta": "bright_magenta",
    "yellow": "bright_yellow",
    "red": "bright_red",
    "panel.border": "bright_cyan",
    "header": "bold bright_magenta",
    "success": "bold bright_green",
    "fail": "dim red",
    "stats": "bright_green",
    "info": "bright_cyan",
    "warn": "bright_yellow",
    "error": "bold bright_red",
})

CYBER = Style(color="bright_green")
CYAN = Style(color="bright_cyan")
MAGENTA = Style(color="bright_magenta")
YELLOW = Style(color="bright_yellow")
RED = Style(color="bright_red")
DIM = Style(color="white", dim=True)
BOLD_GREEN = Style(color="bright_green", bold=True)
BOLD_RED = Style(color="bright_red", bold=True)

console = Console(theme=CYBERPUNK_THEME, highlight=False)

import logging
_debug_logger = None


def setup_debug_log(path: str = "netw_pwn_debug.log"):
    global _debug_logger
    _debug_logger = logging.getLogger("netw_pwn_debug")
    _debug_logger.setLevel(logging.DEBUG)
    if not _debug_logger.handlers:
        h = logging.FileHandler(path, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        _debug_logger.addHandler(h)


def debug_log(msg: str):
    if _debug_logger:
        _debug_logger.debug(msg)


def debug_log_error(msg: str, exc: Exception = None):
    if _debug_logger:
        _debug_logger.error(msg, exc_info=exc is not None)


def cyberpunk_banner() -> str:
    fonts = ["ansi_regular", "cyberlarge", "cybermedium", "doom", "electronic"]
    for font in fonts:
        try:
            return pyfiglet.figlet_format("NETW-PWN", font=font, width=80)
        except Exception:
            continue
    return pyfiglet.figlet_format("NETW-PWN", width=80)


def render_banner():
    banner = cyberpunk_banner()
    lines = banner.split("\n")
    for i, line in enumerate(lines):
        if line.strip():
            color = CYAN if i < len(lines) // 2 else CYBER
            console.print(line, style=color, markup=False)
        else:
            console.print()


def load_wordlist(path: str) -> List[str]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Wordlist bulunamadi: {path}")
    words = []
    with open(p, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            cleaned = line.strip()
            if cleaned:
                words.append(cleaned)
    return words


def load_combo_file(path: str) -> List[Tuple[str, str]]:
    combos = []
    for line in load_wordlist(path):
        parts = line.split(":")
        if len(parts) >= 2:
            combos.append((parts[0], ":".join(parts[1:])))
    return combos


def generate_combos(users: List[str], passwords: List[str]) -> List[Tuple[str, str]]:
    combos = []
    for user in users:
        for pwd in passwords:
            combos.append((user, pwd))
    return combos


def format_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.0f}s"
    m, s = divmod(int(seconds), 60)
    if m < 60:
        return f"{m:02d}:{s:02d}"
    h, m = divmod(m, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def format_rate(count: int, seconds: float) -> str:
    if seconds < 0.1:
        return "---"
    rate = count / seconds
    if rate >= 1000:
        return f"{rate/1000:.1f}k/s"
    return f"{rate:.0f}/s"


def parse_target(target_str: str, default_port: int = 0) -> Tuple[str, int]:
    if ":" in target_str:
        host, port_str = target_str.rsplit(":", 1)
        try:
            return host, int(port_str)
        except ValueError:
            return target_str, default_port
    return target_str, default_port


def save_results_txt(results: List[Dict], path: str):
    with open(path, "w", encoding="utf-8") as f:
        for r in results:
            if r.get("success"):
                f.write(f"{r['protocol']}://{r['username']}:{r['password']}@{r['host']}:{r['port']}\n")


def save_results_json(results: List[Dict], path: str):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)


def save_results_csv(results: List[Dict], path: str):
    if not results:
        return
    keys = ["protocol", "host", "port", "username", "password", "success", "error", "elapsed"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        writer.writeheader()
        for r in results:
            writer.writerow({k: r.get(k, "") for k in keys})


def save_results(results: List[Dict], output_path: str, fmt: str = "json"):
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "txt":
        save_results_txt(results, str(path))
    elif fmt == "csv":
        save_results_csv(results, str(path))
    else:
        if not str(path).endswith(".json"):
            path = path.with_suffix(".json")
        save_results_json(results, str(path))
    return str(path)


def protocol_default_port(protocol: str) -> int:
    ports = {
        "ssh": 22, "ftp": 21, "telnet": 23,
        "http": 80, "https": 443, "http-post": 80,
        "smb": 445, "rdp": 3389,
        "mysql": 3306, "postgres": 5432,
        "redis": 6379, "mongodb": 27017,
        "vnc": 5900, "smtp": 25,
        "pop3": 110, "imap": 143,
        "ldap": 389, "snmp": 161,
    }
    return ports.get(protocol, 0)


def validate_target(host: str, port: int) -> Tuple[str, int, Optional[str]]:
    import socket
    try:
        ips = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        return host, port, None
    except socket.gaierror as e:
        return host, port, f"DNS cozumleme basarisiz: {e}"
