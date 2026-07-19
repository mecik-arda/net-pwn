from typing import Tuple


class BaseProtocolHandler:
    name: str = "base"
    default_port: int = 0

    def __init__(self, host: str, port: int, timeout: float):
        self.host = host
        self.port = port
        self.timeout = timeout

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        raise NotImplementedError
