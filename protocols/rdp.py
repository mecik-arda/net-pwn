import asyncio
import socket
import ssl
import struct
import time as _time
from typing import Tuple
from protocols.base import BaseProtocolHandler


def _asn1_len(data: bytes) -> bytes:
    n = len(data)
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, (n >> 8) & 0xff, n & 0xff])


def _asn1_tag_number(klass: int, constructed: bool, tag: int) -> int:
    return (klass << 6) | (0x20 if constructed else 0) | (tag & 0x1f)


def _write_sequence(inner: bytes) -> bytes:
    return bytes([_asn1_tag_number(0, True, 16)]) + _asn1_len(inner) + inner


def _write_octet_string(data: bytes) -> bytes:
    return bytes([_asn1_tag_number(0, False, 4)]) + _asn1_len(data) + data


def _write_contextual(tag: int, data: bytes) -> bytes:
    return bytes([_asn1_tag_number(2, True, tag)]) + _asn1_len(data) + data


def _write_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.split(".")]
    result = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        stack = []
        while p > 127:
            stack.append((p & 0x7f) | 0x80)
            p >>= 7
        stack.append(p)
        result += bytes(reversed(stack))
    return bytes([_asn1_tag_number(0, False, 6)]) + _asn1_len(result) + result


NTLM_OID = "1.3.6.1.4.1.311.2.2.10"
NTLM_OID_BYTES = _write_oid(NTLM_OID)


def _build_spnego_negotiate(ntlm_token: bytes) -> bytes:
    mech_types = _write_sequence(NTLM_OID_BYTES)
    mech_types_ctx = _write_contextual(0, mech_types)
    mech_token = _write_contextual(2, _write_octet_string(ntlm_token))
    return _write_sequence(mech_types_ctx + mech_token)


def _build_spnego_auth(ntlm_token: bytes) -> bytes:
    response_token = _write_contextual(2, _write_octet_string(ntlm_token))
    return _write_sequence(response_token)


def _build_tsrequest(ntlm_token: bytes, is_negotiate: bool) -> bytes:
    if is_negotiate:
        spnego = _build_spnego_negotiate(ntlm_token)
    else:
        spnego = _build_spnego_auth(ntlm_token)
    nego_tokens = _write_octet_string(spnego)
    nego_tagged = _write_contextual(1, nego_tokens)
    version_int = bytes([0x02, 0x01, 0x02])
    version = _write_contextual(0, version_int)
    return _write_sequence(version + nego_tagged)


def _build_tpkt(data: bytes) -> bytes:
    length = len(data) + 4
    return struct.pack('!BBH', 3, 0, length) + data


def _build_connection_request(protocols: int = 2) -> bytes:
    cr_tpdu = struct.pack('<HHBBBBH', 0, 0, 0, 1, 0, 0, 8)
    rdp_neg = struct.pack('<L', protocols)
    variable = cr_tpdu + rdp_neg
    x224 = struct.pack('!BB', len(variable) + 1, 0xe0) + variable
    return _build_tpkt(x224)


class RDPHandler(BaseProtocolHandler):
    name = "rdp"
    default_port = 3389

    async def authenticate(self, user: str, pwd: str) -> Tuple[bool, str]:
        try:
            from impacket.ntlm import NTLMAuthNegotiate, NTLMAuthChallenge, getNTLMSSPType3
        except ImportError:
            return False, "impacket kurulu degil"

        def _try():
            sock = None
            tls_sock = None
            try:
                sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
                sock.settimeout(self.timeout)

                sock.sendall(_build_connection_request(2))
                resp = _recv_all(sock, 4096, self.timeout)
                if not _check_rdp_response(resp):
                    return False, "RDP baglanti onayi alinamadi"

                tls_sock = _tls_connect(sock, self.host)
                sock = None

                negotiate_token = _build_negotiate(user)

                ts_req = _build_tsrequest(negotiate_token, is_negotiate=True)
                _tls_send(tls_sock, ts_req)

                challenge_data = _tls_recv_until(tls_sock, b'NTLMSSP\x00', self.timeout)
                if not challenge_data:
                    return False, "NTLM challenge alinamadi"

                idx = challenge_data.find(b'NTLMSSP\x00')
                if idx == -1:
                    return False, "NTLM challenge alinamadi"
                challenge_bytes = challenge_data[idx:]

                type1 = NTLMAuthNegotiate()
                type1.fromString(negotiate_token)
                type2 = NTLMAuthChallenge(challenge_bytes)

                domain = _extract_ntlm_field(type2, 'domain_name', 'WORKGROUP')
                auth_token = getNTLMSSPType3(type1, type2, user, pwd, domain)

                ts_auth = _build_tsrequest(auth_token, is_negotiate=False)
                _tls_send(tls_sock, ts_auth)

                tls_sock.settimeout(min(self.timeout, 5.0))
                result = _tls_recv_until(tls_sock, b'', min(self.timeout, 5.0))

                _tls_close(tls_sock)
                tls_sock = None

                if not result:
                    return False, "Kimlik dogrulama basarisiz (baglanti kapatildi)"
                if b'NTLMSSP' in result:
                    return False, "Kimlik dogrulama basarisiz"
                if result[:2] == b'\x03\x00':
                    return True, "Kimlik dogrulama basarili"
                return True, "Kimlik dogrulama basarili"

            except socket.timeout:
                return False, "Baglanti zamanaasimi"
            except ConnectionRefusedError:
                return False, "Baglanti reddedildi"
            except ssl.SSLError as e:
                return False, f"TLS hatasi: {e}"
            except Exception as e:
                return False, str(e)
            finally:
                if tls_sock:
                    try:
                        tls_sock.close()
                    except Exception:
                        pass
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

        return await asyncio.to_thread(_try)


def _recv_all(sock, bufsize: int, timeout: float) -> bytes:
    sock.settimeout(timeout)
    try:
        return sock.recv(bufsize)
    except socket.timeout:
        return b''


def _check_rdp_response(data: bytes) -> bool:
    if len(data) < 4:
        return False
    version, _, tpkt_len = struct.unpack('!BBH', data[:4])
    if version != 3 or tpkt_len < 6:
        return False
    tpdu = data[4:tpkt_len]
    if len(tpdu) < 2 or tpdu[1] != 0xd0:
        return False
    var_part = tpdu[2:]
    if len(var_part) >= 9:
        if var_part[4] == 2:
            selected = struct.unpack('<L', var_part[7:11])[0]
            if not (selected & 2):
                return False
    return True


def _tls_connect(sock, hostname: str):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers('ALL:@SECLEVEL=0')
    except Exception:
        pass
    return ctx.wrap_socket(sock, server_hostname=hostname)


def _tls_send(tls_sock, data: bytes):
    try:
        tls_sock.sendall(data)
    except ssl.SSLWantWriteError:
        pass


def _tls_recv_until(tls_sock, marker: bytes, timeout: float) -> bytes:
    data = b''
    deadline = _time.monotonic() + timeout
    while True:
        if _time.monotonic() > deadline:
            break
        try:
            chunk = tls_sock.recv(4096)
            if not chunk:
                break
            data += chunk
            if marker and marker in data:
                break
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
            continue
        except socket.timeout:
            break
        except Exception:
            break
    return data


def _tls_close(tls_sock):
    try:
        tls_sock.shutdown(socket.SHUT_RDWR)
    except Exception:
        pass
    try:
        tls_sock.close()
    except Exception:
        pass


def _build_negotiate(user: str) -> bytes:
    from impacket.ntlm import NTLMAuthNegotiate
    neg = NTLMAuthNegotiate()
    neg['flags'] = (
        0x00000001 |
        0x00000004 |
        0x00000200 |
        0x00008000 |
        0x00080000 |
        0x00100000 |
        0x00200000 |
        0x80000000
    )
    return neg.getData()


def _extract_ntlm_field(challenge, field: str, default: str) -> str:
    try:
        val = challenge.get(field, b'')
        if isinstance(val, bytes):
            return val.decode('utf-16-le', errors='ignore').rstrip('\x00') or default
    except Exception:
        pass
    return default
