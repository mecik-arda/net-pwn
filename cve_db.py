import re
from typing import Optional, List, Tuple

CVE_DB = {
    "openssh": [
        {"max": "7.2", "cve": "CVE-2016-6210", "severity": "Orta", "desc": "Kullanici enumerasyonu (User Enumeration)"},
        {"max": "7.2", "cve": "CVE-2016-0777", "severity": "Orta", "desc": "SSH roaming key bilgisi sizintisi"},
        {"max": "7.1", "cve": "CVE-2015-5600", "severity": "Yuksek", "desc": "MaxAuthTries atlatma (brute force)"},
        {"max": "6.6", "cve": "CVE-2015-6564", "severity": "Orta", "desc": "Use-after-free ayricalik yukseltme"},
        {"max": "5.8", "cve": "CVE-2008-5161", "severity": "Dusuk", "desc": "CBC mod plaintext recovery"},
    ],
    "apache": [
        {"max": "2.4.49", "cve": "CVE-2021-41773", "severity": "Kritik", "desc": "Path traversal / RCE"},
        {"max": "2.4.50", "cve": "CVE-2021-42013", "severity": "Kritik", "desc": "Path traversal / RCE (bypass)"},
        {"max": "2.4.39", "cve": "CVE-2019-0211", "severity": "Yuksek", "desc": "Worker ayricalik yukseltme"},
        {"max": "2.4.33", "cve": "CVE-2017-9798", "severity": "Orta", "desc": "Optionsbleed - bellek okuma"},
    ],
    "nginx": [
        {"max": "1.20.0", "cve": "CVE-2021-23017", "severity": "Orta", "desc": "DNS cozucu use-after-free"},
        {"max": "1.4.0", "cve": "CVE-2013-2028", "severity": "Yuksek", "desc": "Chunked encoding stack overflow"},
    ],
    "proftpd": [
        {"max": "1.3.5", "cve": "CVE-2015-3306", "severity": "Kritik", "desc": "mod_copy RCE (site cpfr/cpto)"},
        {"max": "1.3.3c", "cve": "CVE-2010-4652", "severity": "Yuksek", "desc": "mod_sql buffer overflow"},
    ],
    "vsftpd": [
        {"max": "2.3.4", "cve": "CVE-2011-2523", "severity": "Kritik", "desc": "Backdoor (smiley face :)) RCE"},
    ],
    "mysql": [
        {"max": "5.7.0", "cve": "CVE-2016-6662", "severity": "Kritik", "desc": "my.cnf overwrite ile RCE"},
        {"max": "5.6.19", "cve": "CVE-2015-0411", "severity": "Yuksek", "desc": "Uzaktan DoS / ayricalik yukseltme"},
    ],
    "mariadb": [
        {"max": "10.2.0", "cve": "CVE-2017-3302", "severity": "Orta", "desc": "Crash recovery use-after-free"},
    ],
    "postgresql": [
        {"max": "9.5.0", "cve": "CVE-2016-5423", "severity": "Yuksek", "desc": "CASE WHEN ile NULL hata injection"},
    ],
    "redis": [
        {"max": "5.0.5", "cve": "CVE-2019-10192", "severity": "Orta", "desc": "HyperLogLog heap buffer overflow"},
        {"max": "4.0.0", "cve": "CVE-2015-4335", "severity": "Yuksek", "desc": "Lua sandbox escape ile RCE"},
    ],
    "bind": [
        {"max": "9.16.0", "cve": "CVE-2020-8616", "severity": "Yuksek", "desc": "DNS amplification / DoS"},
    ],
    "smtp": [
        {"max": "8.14.0", "cve": "CVE-2014-3566", "severity": "Orta", "desc": "POODLE SSLv3 downgrade"},
    ],
}


def _parse_version(ver_str: str) -> Optional[Tuple[int, ...]]:
    s = ver_str.lower()
    if "openssh" in s:
        m = re.search(r"openssh[_-](\d+\.\d+)", s)
        if m:
            return tuple(int(n) for n in m.group(1).split("."))
    if "apache" in s:
        m = re.search(r"apache/(\d+\.\d+\.\d+)", s)
        if m:
            return tuple(int(n) for n in m.group(1).split("."))
    if "nginx" in s:
        m = re.search(r"nginx/(\d+\.\d+\.\d+)", s)
        if m:
            return tuple(int(n) for n in m.group(1).split("."))
    if "proftpd" in s:
        m = re.search(r"proftpd\s+(\d+\.\d+\.\d+)", s)
        if m:
            return tuple(int(n) for n in m.group(1).split("."))
    if "vsftpd" in s:
        m = re.search(r"vsftpd\s+(\d+\.\d+\.\d+)", s)
        if m:
            return tuple(int(n) for n in m.group(1).split("."))
    if "mysql" in s:
        m = re.search(r"(\d+\.\d+\.\d+)-.*mysql", s)
        if m:
            return tuple(int(n) for n in m.group(1).split("."))
    if "mariadb" in s:
        m = re.search(r"(\d+\.\d+\.\d+)-.*mariadb", s)
        if m:
            return tuple(int(n) for n in m.group(1).split("."))
    if "postgresql" in s:
        m = re.search(r"postgresql\s+(\d+\.\d+)", s)
        if m:
            return tuple(int(n) for n in m.group(1).split("."))
    if "redis" in s:
        m = re.search(r"redis[_-](\d+\.\d+\.\d+)", s)
        if m:
            return tuple(int(n) for n in m.group(1).split("."))
    nums = re.findall(r"(\d+)", s)
    if not nums:
        return None
    return tuple(int(n) for n in nums[:4])


def _ver_le(a: Tuple[int, ...], b: Tuple[int, ...]) -> bool:
    for i in range(min(len(a), len(b))):
        if a[i] < b[i]:
            return True
        if a[i] > b[i]:
            return False
    return len(a) <= len(b)


def check_cve(service: str, banner: str) -> List[dict]:
    findings = []
    svc_lower = service.lower()
    banner_lower = banner.lower()

    for svc_key, vulns in CVE_DB.items():
        if svc_key not in banner_lower and svc_key not in svc_lower:
            continue
        banner_ver = _parse_version(banner)
        if not banner_ver:
            continue
        for v in vulns:
            max_ver = _parse_version(v["max"])
            if max_ver and _ver_le(banner_ver, max_ver):
                findings.append(v)
    return findings


def format_cve_warnings(service: str, banner: str) -> str:
    findings = check_cve(service, banner)
    if not findings:
        return ""
    critical = [f for f in findings if f["severity"] == "Kritik"]
    high = [f for f in findings if f["severity"] == "Yuksek"]
    parts = []
    if critical:
        parts.append(f"[Kritik: {critical[0]['cve']}]")
    if high:
        parts.append(f"[Yuksek: {high[0]['cve']}]")
    return " " + " ".join(parts) if parts else ""
