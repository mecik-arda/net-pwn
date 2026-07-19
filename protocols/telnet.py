import asyncio
import socket
import time as _time
from typing import Tuple
from protocols.base import BaseProtocolHandler


class TelnetHandler(BaseProtocolHandler):
    name = "telnet"
    default_port = 23

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        def _try():
            sock = None
            try:
                sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
                sock.settimeout(self.timeout)
                data = b""
                for _ in range(10):
                    try:
                        chunk = sock.recv(1024)
                        data += chunk
                        if any(p in data.lower() for p in [b"login:", b"username:", b"user:"]):
                            break
                    except socket.timeout:
                        break
                sock.sendall(user.encode("utf-8") + b"\r\n")
                for _ in range(10):
                    try:
                        chunk = sock.recv(1024)
                        data += chunk
                        if b"password:" in data.lower() or b"pass:" in data.lower():
                            break
                    except socket.timeout:
                        break
                sock.sendall(pwd.encode("utf-8") + b"\r\n")
                _time.sleep(0.5)
                try:
                    result = sock.recv(4096)
                except socket.timeout:
                    result = b""
                sock.close()
                sock = None
                markers = [b"login incorrect", b"login failed", b"access denied", b"invalid", b"wrong password"]
                for m in markers:
                    if m in result.lower():
                        return False, "Kimlik dogrulama basarisiz"
                return (True, "Giris basarili") if result else (False, "Dogrulanamadi - yanit yok")
            except socket.timeout:
                return False, "Baglanti zamanaasimi"
            except ConnectionRefusedError:
                return False, "Baglanti reddedildi"
            except Exception as e:
                return False, str(e)
            finally:
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

        return await asyncio.to_thread(_try)
