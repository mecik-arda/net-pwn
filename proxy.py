import socket
from typing import Optional, Tuple
from urllib.parse import urlparse

_SOCKS_AVAILABLE = False
try:
    import socks
    _SOCKS_AVAILABLE = True
except ImportError:
    pass


class ProxyConfig:
    def __init__(self, proxy_url: Optional[str] = None):
        self.enabled = proxy_url is not None
        self.proxy_type = None
        self.host = None
        self.port = None
        self.username = None
        self.password = None
        if proxy_url:
            if not _SOCKS_AVAILABLE:
                raise RuntimeError("PySocks kurulu degil. pip install PySocks")
            self._parse(proxy_url)

    def _parse(self, url: str):
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 9050
        self.username = parsed.username
        self.password = parsed.password

        if scheme in ("socks5", "socks5h"):
            self.proxy_type = socks.SOCKS5
        elif scheme == "socks4":
            self.proxy_type = socks.SOCKS4
        elif scheme in ("http", "https"):
            self.proxy_type = socks.HTTP
        else:
            self.proxy_type = socks.SOCKS5

    def create_socket(self, timeout: float = 10) -> socket.socket:
        if not self.enabled:
            return socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s = socks.socksocket(socket.AF_INET, socket.SOCK_STREAM)
        s.set_proxy(self.proxy_type, self.host, self.port,
                    username=self.username, password=self.password)
        s.settimeout(timeout)
        return s

    def __bool__(self):
        return self.enabled


def get_socks_connector(proxy_url: str):
    try:
        from aiohttp_socks import ProxyConnector
        return ProxyConnector.from_url(proxy_url)
    except ImportError:
        return None
