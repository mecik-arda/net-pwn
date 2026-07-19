import re
import sys
import subprocess
from dataclasses import dataclass
from typing import List, Optional, Tuple


@dataclass
class WifiNetwork:
    ssid: str
    bssid: str = ""
    signal: int = 0
    channel: int = 0
    security: str = ""
    band: str = ""


def _run(cmd: list, timeout: float = 15) -> Tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except FileNotFoundError:
        return -1, "", f"command not found: {cmd[0]}"
    except Exception as e:
        return -1, "", str(e)


_IS_WSL = False
if sys.platform != "win32":
    try:
        uname = subprocess.run(["uname", "-r"], capture_output=True, text=True, timeout=2).stdout
        _IS_WSL = "microsoft" in uname.lower() or "wsl" in uname.lower()
    except Exception:
        pass
