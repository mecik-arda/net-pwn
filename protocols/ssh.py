import asyncio
from typing import Tuple
from protocols.base import BaseProtocolHandler


class SSHHandler(BaseProtocolHandler):
    name = "ssh"
    default_port = 22

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        try:
            import paramiko
        except ImportError:
            return False, "paramiko kurulu degil"

        def _try():
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                client.connect(
                    self.host, port=self.port, username=user, password=pwd,
                    timeout=self.timeout, allow_agent=False, look_for_keys=False,
                    banner_timeout=self.timeout, auth_timeout=self.timeout,
                )
                client.close()
                return True, "Kimlik dogrulama basarili"
            except paramiko.AuthenticationException:
                return False, "Kimlik dogrulama basarisiz"
            except Exception as e:
                return False, str(e)

        return await asyncio.to_thread(_try)
