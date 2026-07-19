import re
from typing import List, Tuple
from wifi.base import WifiNetwork, _run


def scan() -> List[WifiNetwork]:
    code, out, err = _run(["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,CHAN,SECURITY", "dev", "wifi", "list"], timeout=15)
    if code == 0 and out:
        networks = []
        for line in out.splitlines():
            parts = line.split(":")
            if len(parts) >= 5:
                ssid = parts[0].strip()
                bssid = parts[1].strip().replace("\\:", ":")
                signal = int(parts[2]) if parts[2].isdigit() else 0
                channel = int(parts[3]) if parts[3].isdigit() else 0
                security = parts[4].strip()
                if security == "" or security == "--":
                    security = "Open"
                if ssid:
                    networks.append(WifiNetwork(ssid=ssid, bssid=bssid, signal=signal, channel=channel, security=security))
        return networks

    code2, out2, _ = _run(["nmcli", "dev", "wifi", "list"], timeout=15)
    if code2 == 0 and out2:
        return _parse_linux_scan(out2)

    code3, out3, _ = _run(["sudo", "iwlist", "scan"], timeout=15)
    if code3 == 0 and out3:
        return _parse_iwlist(out3)

    raise RuntimeError("WiFi tarama icin nmcli veya iwlist bulunamadi. network-manager veya wireless-tools kurun.")


def _parse_linux_scan(output: str) -> List[WifiNetwork]:
    networks = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("IN-USE"):
            continue
        parts = line.split()
        if len(parts) < 6:
            continue
        bssid = parts[1]
        signal = 0
        channel = 0
        security = ""
        ssid_parts = []
        for p in parts[2:]:
            if p.isdigit() and 1 <= int(p) <= 200:
                if signal == 0 and int(p) >= 10:
                    signal = int(p)
                elif channel == 0 and int(p) <= 14:
                    channel = int(p)
                else:
                    break
            elif p.startswith("WPA") or p == "WEP":
                security = p
            elif not p.startswith("Infra") and not p.startswith("Ad-Hoc"):
                ssid_parts.append(p)
            else:
                break
        ssid = " ".join(ssid_parts).strip()
        if ssid and bssid and ":" in bssid:
            networks.append(WifiNetwork(ssid=ssid, bssid=bssid.lower(), signal=signal, channel=channel, security=security))
    return networks


def _parse_iwlist(output: str) -> List[WifiNetwork]:
    networks = []
    current = None
    for line in output.splitlines():
        line = line.strip()
        if "Cell" in line and "Address" in line:
            if current:
                networks.append(current)
            mac = re.search(r'Address:\s*([0-9A-Fa-f:]+)', line)
            current = WifiNetwork(ssid="<hidden>", bssid=mac.group(1).lower() if mac else "")
        elif current:
            essid = re.search(r'ESSID:"(.+)"', line)
            if essid:
                current.ssid = essid.group(1)
            sig = re.search(r'Signal level[=:]\s*(-?\d+)\s*dBm', line, re.IGNORECASE)
            if sig:
                dbm = int(sig.group(1))
                current.signal = min(100, max(0, (dbm + 100) * 2))
            qual = re.search(r'Quality[=:]\s*(\d+)/\d+', line, re.IGNORECASE)
            if qual:
                current.signal = int(int(qual.group(1)) * 100 / 70)
            ch = re.search(r'Channel[=:]\s*(\d+)', line, re.IGNORECASE)
            if ch:
                current.channel = int(ch.group(1))
            enc = re.search(r'Encryption key:(on|off)', line, re.IGNORECASE)
            if enc:
                current.security = "WPA/WPA2" if enc.group(1).lower() == "on" else "Open"
    if current:
        networks.append(current)
    return networks


def brute_force(ssid: str, password: str, timeout: float = 10) -> Tuple[bool, str]:
    code, out, err = _run(["nmcli", "dev", "wifi", "connect", ssid, "password", password], timeout=timeout)
    if code == 0 and "successfully" in out.lower():
        return True, "Baglanti basarili - parola dogru"
    if "secrets were required" in err.lower() or "no network with ssid" in err.lower():
        return False, "Ag bulunamadi"
    if "incorrect" in err.lower() or "invalid" in err.lower() or "wrong" in err.lower():
        return False, "Kimlik dogrulama basarisiz"
    if "Error" in err:
        return False, err.split(":")[-1].strip() if ":" in err else err
    return False, err or out or "baglanti basarisiz"
