import asyncio
from typing import Tuple
from protocols.base import BaseProtocolHandler


class LDAPHandler(BaseProtocolHandler):
    name = "ldap"
    default_port = 389

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        def _try():
            try:
                import ldap3
                server = ldap3.Server(self.host, port=self.port, connect_timeout=self.timeout)
                conn = ldap3.Connection(server, user=user, password=pwd, auto_bind=True)
                conn.unbind()
                return True, "Baglanti basarili"
            except ImportError:
                return False, "ldap3 kurulu degil"
            except Exception as e:
                err = str(e)
                if any(kw in err.lower() for kw in ["invalidcredentials", "authentication", "unauthorized"]):
                    return False, "Kimlik dogrulama basarisiz"
                return False, err

        return await asyncio.to_thread(_try)
