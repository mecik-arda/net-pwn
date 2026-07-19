import asyncio
import poplib
from typing import Tuple
from protocols.base import BaseProtocolHandler


class POP3Handler(BaseProtocolHandler):
    name = "pop3"
    default_port = 110

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        def _try():
            try:
                pop = poplib.POP3(self.host, self.port, timeout=self.timeout)
                pop.user(user)
                pop.pass_(pwd)
                pop.quit()
                return True, "Kimlik dogrulama basarili"
            except poplib.error_proto as e:
                err = str(e)
                if any(kw in err.lower() for kw in ["err", "fail", "invalid", "wrong", "password"]):
                    return False, "Kimlik dogrulama basarisiz"
                return False, err
            except Exception as e:
                return False, str(e)

        return await asyncio.to_thread(_try)
