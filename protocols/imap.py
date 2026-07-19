import asyncio
import imaplib
from typing import Tuple
from protocols.base import BaseProtocolHandler


class IMAPHandler(BaseProtocolHandler):
    name = "imap"
    default_port = 143

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        def _try():
            try:
                imap = imaplib.IMAP4(self.host, self.port)
                imap.login(user, pwd)
                imap.logout()
                return True, "Kimlik dogrulama basarili"
            except imaplib.IMAP4.error as e:
                err = str(e)
                if any(kw in err.lower() for kw in ["authentication", "failed", "invalid", "login"]):
                    return False, "Kimlik dogrulama basarisiz"
                return False, err
            except Exception as e:
                return False, str(e)

        return await asyncio.to_thread(_try)
