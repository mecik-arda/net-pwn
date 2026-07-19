import asyncio
import aiohttp
from typing import Tuple
from protocols.base import BaseProtocolHandler


_HTTP_AUTH_CHECKED = set()


async def _check_http_auth(scheme: str, host: str, port: int, timeout: float) -> Tuple[bool, str]:
    cache_key = f"{scheme}://{host}:{port}"
    if cache_key in _HTTP_AUTH_CHECKED:
        return True, ""
    url = f"{scheme}://{host}:{port}/"
    try:
        connector = aiohttp.TCPConnector(ssl=False) if scheme == "https" else None
        async with aiohttp.ClientSession(connector=connector) as session:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=timeout), allow_redirects=True) as resp:
                if resp.status == 401:
                    _HTTP_AUTH_CHECKED.add(cache_key)
                    return True, ""
                _HTTP_AUTH_CHECKED.add(cache_key)
                if resp.status < 400:
                    return False, "Hedefte HTTP Basic Auth aktif degil (200 OK dondu)"
    except Exception:
        pass
    _HTTP_AUTH_CHECKED.add(cache_key)
    return True, ""


class HTTPBasicHandler(BaseProtocolHandler):
    name = "http"
    default_port = 80

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        auth_active, warn = await _check_http_auth("http", self.host, self.port, self.timeout)
        if not auth_active:
            return False, warn
        url = f"http://{self.host}:{self.port}/"
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, auth=aiohttp.BasicAuth(user, pwd),
                                       timeout=aiohttp.ClientTimeout(total=self.timeout), allow_redirects=True) as resp:
                    if resp.status == 401:
                        return False, "Kimlik dogrulama basarisiz (401)"
                    if resp.status < 400:
                        return True, f"Gecerli kimlik (HTTP {resp.status})"
                    return False, f"HTTP {resp.status}"
        except aiohttp.ClientError as e:
            return False, str(e)
        except asyncio.TimeoutError:
            return False, "Baglanti zamanaasimi"


class HTTPSBasicHandler(BaseProtocolHandler):
    name = "https"
    default_port = 443

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        auth_active, warn = await _check_http_auth("https", self.host, self.port, self.timeout)
        if not auth_active:
            return False, warn
        url = f"https://{self.host}:{self.port}/"
        try:
            connector = aiohttp.TCPConnector(ssl=False)
            async with aiohttp.ClientSession(connector=connector) as session:
                async with session.get(url, auth=aiohttp.BasicAuth(user, pwd),
                                       timeout=aiohttp.ClientTimeout(total=self.timeout), allow_redirects=True) as resp:
                    if resp.status == 401:
                        return False, "Kimlik dogrulama basarisiz (401)"
                    if resp.status < 400:
                        return True, f"Gecerli kimlik (HTTP {resp.status})"
                    return False, f"HTTP {resp.status}"
        except aiohttp.ClientError as e:
            return False, str(e)
        except asyncio.TimeoutError:
            return False, "Baglanti zamanaasimi"


class HTTPPostHandler(BaseProtocolHandler):
    name = "http-post"
    default_port = 80

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        url = f"http://{self.host}:{self.port}/"
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(url, data={"username": user, "password": pwd},
                                        timeout=aiohttp.ClientTimeout(total=self.timeout), allow_redirects=True) as resp:
                    if resp.status == 401:
                        return False, "Kimlik dogrulama basarisiz (401)"
                    if resp.status < 400:
                        return True, f"Gecerli kimlik (HTTP {resp.status})"
                    return False, f"HTTP {resp.status}"
        except aiohttp.ClientError as e:
            return False, str(e)
        except asyncio.TimeoutError:
            return False, "Baglanti zamanaasimi"
