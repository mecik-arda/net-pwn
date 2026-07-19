from typing import Dict, Callable
from protocols.base import BaseProtocolHandler
from protocols.ssh import SSHHandler
from protocols.ftp import FTPHandler
from protocols.telnet import TelnetHandler
from protocols.http import HTTPBasicHandler, HTTPSBasicHandler, HTTPPostHandler
from protocols.smb import SMBHandler
from protocols.rdp import RDPHandler
from protocols.mysql import MySQLHandler
from protocols.postgres import PostgresHandler
from protocols.redis import RedisHandler
from protocols.mongodb import MongoDBHandler
from protocols.vnc import VNCHandler
from protocols.smtp import SMTPHandler
from protocols.pop3 import POP3Handler
from protocols.imap import IMAPHandler
from protocols.ldap import LDAPHandler
from protocols.snmp import SNMPHandler


def _make_adapter(handler_cls):
    async def adapter(host: str, port: int, user: str, pwd: str, timeout: float):
        handler = handler_cls(host, port, timeout)
        return await handler.authenticate(user, pwd)
    return adapter


PROTOCOL_MAP: Dict[str, Callable] = {
    "ssh": _make_adapter(SSHHandler),
    "ftp": _make_adapter(FTPHandler),
    "telnet": _make_adapter(TelnetHandler),
    "http": _make_adapter(HTTPBasicHandler),
    "https": _make_adapter(HTTPSBasicHandler),
    "http-post": _make_adapter(HTTPPostHandler),
    "smb": _make_adapter(SMBHandler),
    "rdp": _make_adapter(RDPHandler),
    "mysql": _make_adapter(MySQLHandler),
    "postgres": _make_adapter(PostgresHandler),
    "redis": _make_adapter(RedisHandler),
    "mongodb": _make_adapter(MongoDBHandler),
    "vnc": _make_adapter(VNCHandler),
    "smtp": _make_adapter(SMTPHandler),
    "pop3": _make_adapter(POP3Handler),
    "imap": _make_adapter(IMAPHandler),
    "ldap": _make_adapter(LDAPHandler),
    "snmp": _make_adapter(SNMPHandler),
}


def get_protocol_handlers(protocols: list = None) -> Dict[str, Callable]:
    if protocols is None or "all" in protocols:
        return dict(PROTOCOL_MAP)
    selected = {}
    for p in protocols:
        p = p.lower().strip()
        if p in PROTOCOL_MAP:
            selected[p] = PROTOCOL_MAP[p]
    return selected


def list_protocols() -> list:
    return sorted(PROTOCOL_MAP.keys())


PROTOCOL_DEPS = {
    "ssh": ("paramiko",),
    "ftp": (),
    "telnet": (),
    "http": ("aiohttp",),
    "https": ("aiohttp",),
    "http-post": ("aiohttp",),
    "smb": ("impacket",),
    "rdp": ("rdp-disabled",),
    "mysql": ("pymysql", "cryptography"),
    "postgres": ("asyncpg",),
    "redis": ("redis",),
    "mongodb": ("pymongo",),
    "vnc": (),
    "smtp": (),
    "pop3": (),
    "imap": (),
    "ldap": ("ldap3",),
    "snmp": ("pysnmp",),
}

_UNSUPPORTED = {"rdp"}


def check_dependencies(protocol_names: list) -> list:
    missing = []
    for proto in protocol_names:
        if proto in _UNSUPPORTED:
            missing.append(f"{proto}: protokol henuz desteklenmiyor, tam NLA implementasyonu gerekli")
            continue
        deps = PROTOCOL_DEPS.get(proto, ())
        for dep in deps:
            try:
                __import__(dep)
            except ImportError:
                missing.append(f"{proto}: '{dep}' kutuphanesi kurulu degil (pip install {dep})")
    return missing
