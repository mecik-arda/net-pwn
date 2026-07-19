import asyncio
from typing import Tuple
from protocols.base import BaseProtocolHandler


try:
    from pysnmp.hlapi.v1arch import get_cmd as _snmp_get_cmd_v7
    from pysnmp.hlapi.v1arch import CommunityData as _SnmpCommunityData
    from pysnmp.hlapi.v1arch import UdpTransportTarget as _SnmpUdpTransportTarget
    from pysnmp.hlapi.v1arch import ObjectType as _SnmpObjectType
    from pysnmp.hlapi.v1arch import ObjectIdentity as _SnmpObjectIdentity
    from pysnmp.hlapi.v1arch import SnmpDispatcher
    SNMP_AVAILABLE = True
except ImportError:
    try:
        from pysnmp.hlapi import getCmd as _snmp_getCmd_v6
        from pysnmp.hlapi import SnmpEngine as _SnmpEngine
        from pysnmp.hlapi import CommunityData as _SnmpCommunityData
        from pysnmp.hlapi import UdpTransportTarget as _SnmpUdpTransportTarget
        from pysnmp.hlapi import ContextData as _SnmpContextData
        from pysnmp.hlapi import ObjectType as _SnmpObjectType
        from pysnmp.hlapi import ObjectIdentity as _SnmpObjectIdentity

        def _snmp_get_cmd_v7(community, target, oid, timeout):
            iterator = _snmp_getCmd_v6(_SnmpEngine(), _SnmpCommunityData(community, mpModel=1),
                                       _SnmpUdpTransportTarget(target, timeout=timeout, retries=0),
                                       _SnmpContextData(), _SnmpObjectType(_SnmpObjectIdentity(oid)))
            return next(iterator)

        SNMP_AVAILABLE = True
    except ImportError:
        SNMP_AVAILABLE = False


class SNMPHandler(BaseProtocolHandler):
    name = "snmp"
    default_port = 161

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        if not SNMP_AVAILABLE:
            return False, "pysnmp kurulu degil"

        def _try():
            try:
                community = pwd if pwd else (user if user else "public")
                error_indication, error_status, error_index, var_binds = _snmp_get_cmd_v7(
                    community, (self.host, self.port), "1.3.6.1.2.1.1.1.0", int(self.timeout))
                if error_indication:
                    err = str(error_indication)
                    if any(kw in err.lower() for kw in ["auth", "noaccess", "wrong", "community"]):
                        return False, f"Kimlik dogrulama basarisiz: {err}"
                    return False, err
                if error_status:
                    return False, f"SNMP hatasi: {error_status.prettyPrint()}"
                if var_binds:
                    return True, f"Gecerli community string: {community}"
                return False, "Yanit yok"
            except StopIteration:
                return False, "SNMP yaniti yok"
            except Exception as e:
                err = str(e)
                if any(kw in err.lower() for kw in ["auth", "community", "timeout", "noaccess"]):
                    return False, "Kimlik dogrulama basarisiz"
                return False, err

        return await asyncio.to_thread(_try)
