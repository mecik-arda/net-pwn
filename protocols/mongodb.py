import asyncio
from typing import Tuple
from protocols.base import BaseProtocolHandler


class MongoDBHandler(BaseProtocolHandler):
    name = "mongodb"
    default_port = 27017

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        def _try():
            try:
                import pymongo
                client = pymongo.MongoClient(host=self.host, port=self.port, username=user, password=pwd,
                                             authSource="admin", serverSelectionTimeoutMS=int(self.timeout * 1000),
                                             connectTimeoutMS=int(self.timeout * 1000))
                client.admin.command("ping")
                client.close()
                return True, "Kimlik dogrulama basarili"
            except ImportError:
                return False, "pymongo kurulu degil"
            except Exception as e:
                err = str(e)
                if any(kw in err.lower() for kw in ["authentication failed", "bad auth", "unauthorized"]):
                    return False, "Kimlik dogrulama basarisiz"
                return False, err

        return await asyncio.to_thread(_try)
