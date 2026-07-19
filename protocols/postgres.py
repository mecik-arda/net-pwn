from typing import Tuple
from protocols.base import BaseProtocolHandler


class PostgresHandler(BaseProtocolHandler):
    name = "postgres"
    default_port = 5432

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        try:
            import asyncpg
            conn = await asyncpg.connect(host=self.host, port=self.port, user=user, password=pwd, timeout=self.timeout)
            await conn.close()
            return True, "Kimlik dogrulama basarili"
        except ImportError:
            return False, "asyncpg kurulu degil"
        except Exception as e:
            err = str(e)
            if any(kw in err.lower() for kw in ["password", "authentication", "invalid"]):
                return False, "Kimlik dogrulama basarisiz"
            return False, err
