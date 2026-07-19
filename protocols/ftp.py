import asyncio
import ftplib
from typing import Tuple
from protocols.base import BaseProtocolHandler


class FTPHandler(BaseProtocolHandler):
    name = "ftp"
    default_port = 21

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        def _try():
            try:
                ftp = ftplib.FTP()
                ftp.connect(self.host, self.port, timeout=self.timeout)
                ftp.login(user, pwd)
                ftp.quit()
                return True, "Giris basarili"
            except ftplib.error_perm as e:
                err = str(e)
                if "530" in err or "Login" in err or "incorrect" in err.lower():
                    return False, "Kimlik dogrulama basarisiz"
                return False, err
            except Exception as e:
                return False, str(e)

        return await asyncio.to_thread(_try)
