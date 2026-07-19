import asyncio
import ipaddress
import subprocess
import sys
from typing import List, Tuple, Dict
from cve_db import format_cve_warnings


PORT_SERVICE_MAP: Dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "smb",
    1433: "mssql",
    1521: "oracle",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    5900: "vnc",
    6379: "redis",
    8080: "http",
    8443: "https",
    27017: "mongodb",
}


TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445, 993, 995,
             1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]


def _identify_service(port: int, banner: str) -> str:
    if not banner:
        return PORT_SERVICE_MAP.get(port, "")
    b = banner.lower()
    if b.startswith("ssh-"):
        ver = banner.split(" ")[0] if " " not in banner else banner.split(" ")[0]
        result = f"ssh ({ver})"
    elif b.startswith("220 ") and ("smtp" in b or "mail" in b or "esmtp" in b):
        result = f"smtp ({banner[:60]})"
    elif b.startswith("220 ") or "ftp" in b:
        result = f"ftp ({banner[:60]})"
    elif b.startswith("http/") or b.startswith("HTTP/"):
        server = ""
        for line in banner.splitlines():
            if line.lower().startswith("server:"):
                server = line.split(":", 1)[1].strip()[:30]
        result = f"http ({server})" if server else "http"
    elif b.startswith("+ok") or b.startswith("-err"):
        result = f"pop3 ({banner[:40]})"
    elif b.startswith("* ok") or b.startswith("* OK"):
        result = f"imap ({banner[:40]})"
    elif b.startswith("rfb "):
        ver = banner.split(" ")[1] if len(banner.split(" ")) > 1 else ""
        result = f"vnc ({ver})" if ver else "vnc"
    elif (len(b) > 0 and b[0] == "\x16") or "ssl" in b:
        result = PORT_SERVICE_MAP.get(port, "tls/ssl")
    elif banner.startswith("+") or banner.startswith("-") or banner.startswith(":"):
        result = f"redis ({banner[:40]})"
    else:
        static = PORT_SERVICE_MAP.get(port, "")
        result = f"{static} ({banner[:50]})" if static else banner[:60]
    cve = format_cve_warnings(result, banner)
    return result + cve


async def _check_port(host: str, port: int, timeout: float, sem: asyncio.Semaphore) -> Tuple[int, bool, str]:
    async with sem:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
            banner = ""
            try:
                banner = (await asyncio.wait_for(reader.read(1024), timeout=min(timeout, 1.5))).decode("utf-8", errors="ignore").strip()
            except Exception:
                pass
            http_ports = {80, 443, 8000, 8080, 8443, 9000}
            if not banner or port in http_ports:
                try:
                    probe = b"HEAD / HTTP/1.0\r\n\r\n" if not banner else b"\r\n"
                    writer.write(probe)
                    await asyncio.wait_for(writer.drain(), timeout=0.5)
                    extra = (await asyncio.wait_for(reader.read(2048), timeout=min(timeout, 1.0))).decode("utf-8", errors="ignore").strip()
                    if extra:
                        banner = (banner + "\n" + extra).strip()
                except Exception:
                    pass
            writer.close()
            await writer.wait_closed()
            service = _identify_service(port, banner)
            return port, True, service
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return port, False, ""


async def scan_ports(host: str, ports: List[int] = None, timeout: float = 2.0, concurrency: int = 200) -> List[Tuple[int, str]]:
    if ports is None:
        ports = list(TOP_PORTS)
    sem = asyncio.Semaphore(concurrency)
    tasks = [_check_port(host, p, timeout, sem) for p in ports]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    open_ports = []
    for r in results:
        if isinstance(r, tuple) and r[1]:
            open_ports.append((r[0], r[2]))
    return sorted(open_ports, key=lambda x: x[0])


def scan_ports_sync(host: str, ports: List[int] = None, timeout: float = 2.0, concurrency: int = 200) -> List[Tuple[int, str]]:
    return asyncio.run(scan_ports(host, ports, timeout, concurrency))


def expand_cidr(target: str) -> List[str]:
    try:
        net = ipaddress.ip_network(target, strict=False)
        if net.num_addresses > 65536:
            return [str(net.network_address)]
        return [str(ip) for ip in net.hosts()]
    except ValueError:
        return [target]


async def _ping_host(host: str, timeout: float, sem: asyncio.Semaphore) -> Tuple[str, bool]:
    async with sem:
        try:
            if sys.platform == "win32":
                proc = await asyncio.create_subprocess_exec(
                    "ping", "-n", "1", "-w", str(int(timeout * 1000)), host,
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
                )
            else:
                proc = await asyncio.create_subprocess_exec(
                    "ping", "-c", "1", "-W", str(int(timeout)), host,
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
                )
            code = await asyncio.wait_for(proc.wait(), timeout=timeout + 1)
            return host, code == 0
        except Exception:
            return host, False


async def discover_hosts(hosts: List[str], timeout: float = 1.0, concurrency: int = 100) -> List[str]:
    sem = asyncio.Semaphore(concurrency)
    tasks = [_ping_host(h, timeout, sem) for h in hosts]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    alive = []
    for r in results:
        if isinstance(r, tuple) and r[1]:
            alive.append(r[0])
    return sorted(alive, key=lambda ip: [int(o) for o in ip.split(".")])


def discover_hosts_sync(hosts: List[str], timeout: float = 1.0, concurrency: int = 100) -> List[str]:
    return asyncio.run(discover_hosts(hosts, timeout, concurrency))
