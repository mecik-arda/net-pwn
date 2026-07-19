import asyncio
import smtplib
from typing import Tuple
from protocols.base import BaseProtocolHandler


class SMTPHandler(BaseProtocolHandler):
    name = "smtp"
    default_port = 25

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        def _try():
            try:
                smtp = smtplib.SMTP(self.host, self.port, timeout=self.timeout)
                smtp.ehlo_or_helo_if_needed()
                if smtp.has_extn("STARTTLS"):
                    try:
                        smtp.starttls()
                    except Exception:
                        pass
                smtp.login(user, pwd)
                smtp.quit()
                return True, "Kimlik dogrulama basarili"
            except smtplib.SMTPAuthenticationError:
                return False, "Kimlik dogrulama basarisiz"
            except Exception as e:
                err = str(e)
                if any(kw in err.lower() for kw in ["auth", "login", "password"]):
                    return False, "Kimlik dogrulama basarisiz"
                return False, err

        return await asyncio.to_thread(_try)
