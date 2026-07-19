import asyncio
from typing import Tuple
from protocols.base import BaseProtocolHandler


class SMBHandler(BaseProtocolHandler):
    name = "smb"
    default_port = 445

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        def _try():
            try:
                from impacket.smbconnection import SMBConnection
                conn = SMBConnection(self.host, self.host, sess_port=self.port, timeout=int(self.timeout))
                conn.login(user, pwd)
                conn.logoff()
                return True, "Kimlik dogrulama basarili"
            except ImportError:
                return False, "impacket kurulu degil"
            except Exception as e:
                err = str(e)
                if any(kw in err.lower() for kw in ["status_logon_failure", "access denied", "bad password"]):
                    return False, "Kimlik dogrulama basarisiz"
                return False, err

        return await asyncio.to_thread(_try)
