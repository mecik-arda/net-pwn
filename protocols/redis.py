import asyncio
from typing import Tuple
from protocols.base import BaseProtocolHandler


class RedisHandler(BaseProtocolHandler):
    name = "redis"
    default_port = 6379

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        def _try():
            try:
                import redis
                r = redis.Redis(host=self.host, port=self.port, password=pwd,
                                socket_connect_timeout=self.timeout, socket_timeout=self.timeout,
                                username=user if user else None)
                r.ping()
                r.close()
                return True, "Kimlik dogrulama basarili"
            except ImportError:
                return False, "redis-py kurulu degil"
            except Exception as e:
                err = str(e)
                if any(kw in err.lower() for kw in ["invalid password", "auth", "denied", "no password"]):
                    return False, "Kimlik dogrulama basarisiz"
                return False, err

        return await asyncio.to_thread(_try)
