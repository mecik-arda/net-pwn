import re
import sys
import random
import subprocess
from typing import Tuple, Optional


def _run(cmd: list, timeout: float = 10) -> Tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except Exception as e:
        return -1, "", str(e)


def _random_mac() -> str:
    mac = [random.randint(0x00, 0xff) for _ in range(6)]
    mac[0] = (mac[0] & 0xFC) | 0x02
    return ":".join(f"{b:02x}" for b in mac)


def list_interfaces() -> list:
    if sys.platform == "win32":
        code, out, _ = _run(["netsh", "interface", "show", "interface"])
        if code != 0:
            return []
        ifaces = []
        for line in out.splitlines():
            parts = line.strip().split()
            if len(parts) >= 4 and parts[0] in ("Enabled", "Disabled", "Connected", "Disconnected"):
                name = " ".join(parts[3:])
                ifaces.append({"name": name, "status": parts[0]})
        return ifaces
    else:
        import glob
        ifaces = []
        for iface in glob.glob("/sys/class/net/*"):
            name = iface.split("/")[-1]
            if name == "lo":
                continue
            with open(f"{iface}/operstate") as f:
                state = f.read().strip()
            with open(f"{iface}/address") as f:
                mac = f.read().strip()
            ifaces.append({"name": name, "status": state, "mac": mac})
        return ifaces


def get_current_mac(interface: str) -> Optional[str]:
    if sys.platform == "win32":
        code, out, _ = _run(["getmac", "/v", "/fo", "csv"])
        if code != 0:
            return None
        for line in out.splitlines():
            if interface.lower() in line.lower():
                parts = line.split(",")
                for p in parts:
                    p = p.strip().strip('"')
                    if re.match(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$", p):
                        return p.replace("-", ":").lower()
        return None
    else:
        try:
            with open(f"/sys/class/net/{interface}/address") as f:
                return f.read().strip().lower()
        except FileNotFoundError:
            code, out, _ = _run(["ip", "link", "show", interface])
            if code == 0:
                m = re.search(r"link/ether\s+([0-9a-f:]+)", out)
                if m:
                    return m.group(1).lower()
        return None


def spoof_mac(interface: str, new_mac: Optional[str] = None) -> Tuple[bool, str]:
    if new_mac is None:
        new_mac = _random_mac()

    current = get_current_mac(interface)
    if current is None:
        return False, f"Arayuz bulunamadi: {interface}"

    if sys.platform == "win32":
        reg_key = (
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Class"
            r"\{4D36E972-E325-11CE-BFC1-08002BE10318}"
        )
        code, out, _ = _run(["reg", "query", reg_key], timeout=5)
        if code != 0:
            return False, f"Ag adaptoru kayit defteri bulunamadi: {out}"

        target_key = None
        for line in out.splitlines():
            if reg_key in line and line.strip() != reg_key:
                key_path = line.strip()
                c, adapt_out, _ = _run(["reg", "query", key_path, "/v", "DriverDesc"], timeout=5)
                if c == 0 and interface.lower() in adapt_out.lower():
                    target_key = key_path
                    break

        if not target_key:
            return False, f"'{interface}' icin kayit defteri anahtari bulunamadi"

        mac_formatted = new_mac.replace(":", "").replace("-", "").upper()
        if len(mac_formatted) != 12:
            return False, f"Gecersiz MAC formati: {new_mac}"

        _run(["reg", "add", target_key, "/v", "NetworkAddress", "/t", "REG_SZ", "/d", mac_formatted, "/f"], timeout=5)

        code, _, err = _run(
            ["powershell", "-Command",
             f"Disable-NetAdapter -Name '{interface}' -Confirm:$false; Start-Sleep 1; Enable-NetAdapter -Name '{interface}' -Confirm:$false"],
            timeout=15
        )
        if code != 0:
            return False, f"Arayuz yeniden baslatilamadi: {err} (MAC kayit defterine yazildi, restart sonrasi aktif olur)"

        return True, f"MAC degistirildi: {current} -> {new_mac} (arayuz: {interface})"

    else:
        code, _, err = _run(["sudo", "ip", "link", "set", "dev", interface, "down"], timeout=5)
        if code != 0:
            return False, f"Arayuz kapatilamadi (sudo gerekli): {err}"
        code, _, err = _run(["sudo", "ip", "link", "set", "dev", interface, "address", new_mac], timeout=5)
        if code != 0:
            _run(["sudo", "ip", "link", "set", "dev", interface, "up"], timeout=5)
            return False, f"MAC ayarlanamadi: {err}"
        code, _, err = _run(["sudo", "ip", "link", "set", "dev", interface, "up"], timeout=5)
        if code != 0:
            return False, f"Arayuz acilamadi: {err}"
        return True, f"MAC degistirildi: {current} -> {new_mac} (arayuz: {interface})"


def restore_mac(interface: str) -> Tuple[bool, str]:
    if sys.platform == "win32":
        reg_key = (
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Class"
            r"\{4D36E972-E325-11CE-BFC1-08002BE10318}"
        )
        code, out, _ = _run(["reg", "query", reg_key], timeout=5)
        target_key = None
        for line in out.splitlines():
            if reg_key in line and line.strip() != reg_key:
                key_path = line.strip()
                c, adapt_out, _ = _run(["reg", "query", key_path, "/v", "DriverDesc"], timeout=5)
                if c == 0 and interface.lower() in adapt_out.lower():
                    target_key = key_path
                    break
        if target_key:
            _run(["reg", "delete", target_key, "/v", "NetworkAddress", "/f"], timeout=5)
            _run(["powershell", "-Command",
                  f"Disable-NetAdapter -Name '{interface}' -Confirm:$false; Start-Sleep 1; Enable-NetAdapter -Name '{interface}' -Confirm:$false"],
                 timeout=15)
        return True, f"MAC orijinal haline donduruldu: {interface}"
    else:
        code, _, err = _run(["sudo", "ip", "link", "set", "dev", interface, "down"], timeout=5)
        if code != 0:
            return False, f"Arayuz kapatilamadi: {err}"
        code, _, err = _run(["sudo", "macchanger", "-p", interface], timeout=5)
        if code != 0:
            _run(["sudo", "ip", "link", "set", "dev", interface, "up"], timeout=5)
            return False, "macchanger bulunamadi, manuel geri yukleme gerekli"
        _run(["sudo", "ip", "link", "set", "dev", interface, "up"], timeout=5)
        return True, f"MAC orijinal haline donduruldu: {interface}"
