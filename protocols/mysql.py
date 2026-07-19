import asyncio
from typing import Tuple
from protocols.base import BaseProtocolHandler


class MySQLHandler(BaseProtocolHandler):
    name = "mysql"
    default_port = 3306

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        def _try():
            try:
                import pymysql
                conn = pymysql.connect(host=self.host, port=self.port, user=user, password=pwd,
                                       connect_timeout=int(self.timeout), read_timeout=int(self.timeout), write_timeout=int(self.timeout))
                conn.close()
                return True, "Kimlik dogrulama basarili"
            except ImportError:
                return False, "pymysql kurulu degil"
            except Exception as e:
                err = str(e)
                if any(kw in err for kw in ["Access denied", "authentication", "password"]):
                    return False, "Kimlik dogrulama basarisiz"
                return False, err

        return await asyncio.to_thread(_try)
