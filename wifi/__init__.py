import sys
from typing import List, Tuple
from wifi.base import WifiNetwork, _IS_WSL
from wifi.windows import scan as _win_scan, brute_force as _win_brute
from wifi.linux import scan as _linux_scan, brute_force as _linux_brute


def scan_wifi() -> List[WifiNetwork]:
    if _IS_WSL:
        raise RuntimeError("WSL uzerinden WiFi tarama yapilamaz. Bu komutu Windows tarafinda calistirin.")
    if sys.platform == "win32":
        return _win_scan()
    return _linux_scan()


def wifi_brute_force(ssid: str, password: str, bssid: str = "", timeout: float = 12) -> Tuple[bool, str]:
    if sys.platform == "win32":
        return _win_brute(ssid, password, timeout)
    return _linux_brute(ssid, password, timeout)
