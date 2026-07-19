import asyncio
import socket
from typing import Tuple
from protocols.base import BaseProtocolHandler


class RDPHandler(BaseProtocolHandler):
    name = "rdp"
    default_port = 3389

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        return False, "RDP brute force tam NLA implementasyonu gerektirir - RDP icin hydra/ncrack kullanin"
