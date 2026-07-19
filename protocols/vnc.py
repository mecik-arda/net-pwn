import asyncio
import socket
import struct
from typing import Tuple
from protocols.base import BaseProtocolHandler
from protocols._vnc_crypto import _vnc_des_encrypt


class VNCHandler(BaseProtocolHandler):
    name = "vnc"
    default_port = 5900

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        def _try():
            try:
                sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
                sock.settimeout(self.timeout)
                banner = sock.recv(12)
                if not banner.startswith(b"RFB "):
                    sock.close()
                    return False, "VNC servisi degil"
                sock.send(b"RFB 003.003\n")
                auth_result = sock.recv(4)
                if len(auth_result) < 4:
                    sock.close()
                    return False, "VNC kimlik yaniti yok"
                num_schemes = auth_result[0]
                auth_schemes = []
                if num_schemes == 0:
                    reason_len = struct.unpack(">I", sock.recv(4))[0]
                    reason = sock.recv(reason_len).decode("utf-8", errors="ignore")
                    sock.close()
                    return False, reason
                for _ in range(num_schemes):
                    scheme_data = sock.recv(1)
                    auth_schemes.append(scheme_data[0])
                if 2 not in auth_schemes:
                    sock.close()
                    return False, f"VNC password auth desteklenmiyor: {auth_schemes}"
                sock.send(b"\x02")
                challenge = sock.recv(16)
                if len(challenge) != 16:
                    sock.close()
                    return False, "Gecersiz VNC challenge"
                key = pwd.encode("utf-8")[:8].ljust(8, b"\x00")
                encrypted = _vnc_des_encrypt(challenge, key)
                sock.send(encrypted)
                result = sock.recv(4)
                status = struct.unpack(">I", result)[0]
                sock.close()
                if status == 0:
                    return True, "Kimlik dogrulama basarili"
                return False, "Kimlik dogrulama basarisiz"
            except socket.timeout:
                return False, "Baglanti zamanaasimi"
            except ConnectionRefusedError:
                return False, "Baglanti reddedildi"
            except Exception as e:
                return False, str(e)

        return await asyncio.to_thread(_try)
