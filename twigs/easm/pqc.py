"""Post-quantum cryptography (PQC) readiness checks.

The urgent quantum risk is "harvest now, decrypt later": traffic recorded
today can be decrypted once a large enough quantum computer exists, unless
the key exchange was post-quantum. The fix that is deployed today is hybrid
key exchange - classical (X25519 / ECDH) combined with ML-KEM (FIPS 203) - in
TLS 1.3 and SSH. Signatures/certificates (RSA, ECDSA -> ML-DSA) only need to
be quantum-safe by the time an attacker could forge them, so they are less
urgent and are only reported when a certificate outlives NIST's deprecation
dates.

Three checks:

  * TLS key exchange (per TLS port). Our scanner's TLS library (OpenSSL
    1.1/3.0) cannot do ML-KEM, so a TLS 1.3 ClientHello is built by hand and
    only the server's first reply is read - no key exchange is completed and
    no post-quantum maths is needed on our side:
      - a ClientHello offering classical groups with an X25519 key share:
        does the server speak TLS 1.3 at all, and does it prefer a hybrid
        group (it then asks us to retry with it - HelloRetryRequest)?
      - one ClientHello per hybrid group, offering only that group with an
        empty key share: a server that supports it must answer with a
        HelloRetryRequest naming it; one that does not sends an alert.
    Two to five short, ordinary-looking handshakes per port.
  * SSH key exchange, from nmap's ssh2-enum-algos output (the server's
    KEXINIT algorithm list): mlkem768x25519-sha256 / sntrup761x25519-sha512.
  * Certificate signature keys: RSA / ECDSA certificates valid beyond NIST
    IR 8547's dates (112-bit-security keys deprecated after 2030, all RSA /
    ECC disallowed after 2035), and ML-DSA certificates when they appear.

Missing post-quantum key exchange is not exploitable today, so findings are
LOW (or INFO for a supported / positive result).
"""
import os
import re
import base64
import socket
import struct
import hashlib
import logging
import ssl
from datetime import datetime, timezone

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    HAVE_CRYPTOGRAPHY = True
except ImportError:
    HAVE_CRYPTOGRAPHY = False

from .constants import RATING_INFO, RATING_LOW, RATING_MEDIUM, ISSUE_TYPE_PQC, PROBE_TIMEOUT_SHORT
from .util import _new_issue, _is_ip_address
from .ssl_checks import _get_tls_candidate_ports

# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------

# Hybrid post-quantum TLS named groups (IANA TLS Supported Groups registry).
PQ_GROUPS = {
    0x11EC: 'X25519MLKEM768',
    0x11EB: 'SecP256r1MLKEM768',
    0x11ED: 'SecP384r1MLKEM1024',
}
# Pre-standard Kyber draft group: superseded by X25519MLKEM768 and being
# removed from browsers/servers - supporting only this is not a fix.
DRAFT_GROUPS = {
    0x6399: 'X25519Kyber768Draft00',
}
CLASSIC_GROUPS = {
    0x001D: 'x25519', 0x0017: 'secp256r1', 0x0018: 'secp384r1', 0x001E: 'x448', 0x0019: 'secp521r1',
}
GROUP_NAMES = {}
for _g in (CLASSIC_GROUPS, PQ_GROUPS, DRAFT_GROUPS):
    GROUP_NAMES.update(_g)

# SHA-256("HelloRetryRequest"): the fixed ServerHello.random of an HRR (RFC 8446 4.1.3)
HRR_RANDOM = hashlib.sha256(b'HelloRetryRequest').digest()

_CIPHERS_TLS13 = [0x1301, 0x1302, 0x1303]
# TLS 1.2 ECDHE suites, so a TLS 1.2-only server answers with a ServerHello
# (telling us it lacks TLS 1.3) instead of a bare alert
_CIPHERS_TLS12 = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D]
_SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
             0x0807, 0x0808, 0x0203, 0x0201]

# A real ML-KEM-768 encapsulation (public) key, generated once with OpenSSL 3.5
# (openssl genpkey -algorithm ML-KEM-768). Sent in the large-ClientHello test
# so the handshake is byte-for-byte the size a post-quantum browser sends; the
# private key was discarded - twigs never completes the key exchange.
MLKEM768_EK = base64.b64decode(
    'p4mnszBsZ+iJ4kpb3Xo9WlaRRBE/NpqfxPgRFdYsOhtOOUXLEbcPShBQoqtFMYkirEqLePxr'
    'BxsC3VJuJqVYGmRpgksIBBBz1yPCLGpNLJAGf2lphJYQlpdTXAJJpLA4zDWXL1tx10eGpLd+'
    'vni+iTmDeNs4hyJEVfFveGNgyMsVREBmLyupUlqazNZAEdRKH1OJqmUZNqZ/UnRHSJdr5XoC'
    'oxyvkgG4hGnEOfAF6ok3bReV4vrPSrAHXTbC1Wg1peUcGAAX2HtaZwZmCsN8p/EEwieR4AZz'
    'HdLNslAaSfpv66EIjnUVkKZMTHgc4UAtqjx2myWLUBoSQvNMhZaiuJVQvRLBJfe5n7Ghktqa'
    'BNE2pOWNVhEqFjpH9GJYTNy+7HuQU8yXK3xFhWKemypFFMLIpWyKStkwDPXHW4iRJsiNGQZx'
    'huyg7To5inKfH4eg5XVqrAzFaKyu42fHCHG2kGdSUBKc1sI+HTosl1VIx6OgHMMsn4e0RfgI'
    'BNEGjWMhAOE+UxWtd9heZhDGzwFRr/kVncFMJwVrG8tKc1YAWGcI0XwlsQezbXlDVAB+JrFU'
    'UPYhUkixWDyk7Rq0tnfODQtl0ppq/SyR3lFQqFU4i4xrmdUeU9Qqxkdof2VBDTwN+wlp2ox2'
    'bUAiaslzitmDLvOpKExInER27MeGMIc36ZGBK5Yx+9VDxyvHKhKMUfpz+nphOTsi0zO6s5Wo'
    '18iEMbCFNmEF87ZstSiMMZrIfIu3G/w5Rze5qaNauYUVjiQkDxop65jG7JZIevgOJFmPmzOr'
    'v7wSxRIfYfAqfNahcrIjOmtrI5Sd02hEBAk9ifk0v7PP/2FwqrRMOpys+ojCPXCbt/ujiLsc'
    'rRBmbkQcYhUBQQyoMbMiM6eHnFVk2YKQqPKYdpHLpaoODhxul7S0y9qQ4VVRdeKzbNQhTqut'
    '3/m03HeZt3ETAyYL89EE/Zmcb0Bk7micKdBV/aCELPux60o95ilOWAqSG0Zi89FS4Xxi+cNu'
    'amaVp+m59aGoM7gLIosCAkaU9JRaVMsdpsMD2+kOl2FwXmVQBEGj5hOXmjXKUCqnPvAD60WD'
    'egqd5JsNLZBo4Nk0DHERAKaufsVoZQd2d9NHe9lu0IQcnSyGPeoqkItmuzxwMzMLnMydTISN'
    'cCnG8Fx/ilexg+o6qaktfWV3gvw6Bllmz1ESwNEjjkJQ5caAMSWzjjcodlF57hFZlrhKExsa'
    't/nN+9FA8dotHgqwChZv0Def93wwIOSB55pnU6M29BG3lUJVZvsBx2GEpBsYadBzwnMGYcxK'
    'wLJ33BY26dF8enstn8N2+RBuk8WS9JwqGVRtYcS59uV4pXuqW6NWaQJ2u4qanFaNRhtwRDSI'
    'ETzARqJt5tfIVqYyYZwccDywDSaXogKOSQkbTQcYiOloqWkAYzi3VbamiMKwJyUpJekf4mMi'
    'bEaZ7LgelSIBjrlGfHiBBLLC3kFUQLFO3eFFnGqlvWwYBnLJ9fMRqHK1HFRXGrCL4/aSV9Z7'
    'pPU/ioFb5gk9BNpXIaOXCLinxfl7xf4Io0gid9XYT6D+JBcx2M7wBQPzKktBH0p8P2M='
)

TLS_READ_LIMIT = 16384

# ---------------------------------------------------------------------------
# Protocols that start in plain text and switch to TLS
# ---------------------------------------------------------------------------

STARTTLS_TIMEOUT = 15        # SMTP servers may delay their greeting (tarpitting)


def _readline_until(sock, done, limit=8192):
    """Read CRLF-terminated lines until done(line) is True; -> (lines, last)."""
    buf, lines = b'', []
    while len(buf) < limit:
        chunk = sock.recv(1024)
        if not chunk:
            break
        buf += chunk
        while b'\n' in buf:
            line, buf = buf.split(b'\n', 1)
            line = line.rstrip(b'\r').decode('latin-1')
            lines.append(line)
            if done(line):
                return lines, line
    return lines, None


def _smtp_line_end(line):
    return len(line) >= 4 and line[3] == ' '


def _up_smtp(sock):
    _, last = _readline_until(sock, _smtp_line_end)
    if not last or not last.startswith('220'):
        return False
    sock.sendall(b'EHLO twigs-easm.invalid\r\n')
    lines, last = _readline_until(sock, _smtp_line_end)
    if not last or not last.startswith('250') or not any('STARTTLS' in l.upper() for l in lines):
        return False
    sock.sendall(b'STARTTLS\r\n')
    _, last = _readline_until(sock, _smtp_line_end)
    return bool(last and last.startswith('220'))


def _up_imap(sock):
    _, first = _readline_until(sock, lambda l: True)
    if not first or not first.startswith('* OK'):
        return False
    sock.sendall(b'a1 STARTTLS\r\n')
    _, last = _readline_until(sock, lambda l: l.startswith('a1 '))
    return bool(last and last.upper().startswith('A1 OK'))


def _up_pop3(sock):
    _, first = _readline_until(sock, lambda l: True)
    if not first or not first.startswith('+OK'):
        return False
    sock.sendall(b'STLS\r\n')
    _, last = _readline_until(sock, lambda l: True)
    return bool(last and last.startswith('+OK'))


def _up_ftp(sock):
    _, last = _readline_until(sock, _smtp_line_end)
    if not last or not last.startswith('220'):
        return False
    sock.sendall(b'AUTH TLS\r\n')
    _, last = _readline_until(sock, _smtp_line_end)
    return bool(last and last.startswith('234'))


# LDAPv3 ExtendedRequest, messageID 1, requestName 1.3.6.1.4.1.1466.20037 (StartTLS)
_LDAP_STARTTLS = bytes.fromhex('301d02010177188016') + b'1.3.6.1.4.1.1466.20037'


def _up_ldap(sock):
    sock.sendall(_LDAP_STARTTLS)
    resp = sock.recv(4096)
    # ExtendedResponse (tag 0x78) with resultCode success (ENUMERATED 0)
    return b'\x78' in resp and b'\x0a\x01\x00' in resp


# TPKT + X.224 Connection Request + RDP_NEG_REQ asking for TLS / CredSSP
_RDP_NEG_REQ = bytes.fromhex('030000130ee000000000000100080003000000')


def _up_rdp(sock):
    sock.sendall(_RDP_NEG_REQ)
    resp = sock.recv(1024)
    # RDP_NEG_RSP (type 0x02) selecting PROTOCOL_SSL (1) or PROTOCOL_HYBRID (2/8)
    if len(resp) < 19 or resp[11] != 0x02:
        return False
    selected = struct.unpack('<I', resp[15:19])[0]
    return selected in (1, 2, 8)


def _up_postgres(sock):
    sock.sendall(bytes.fromhex('0000000804d2162f'))        # SSLRequest
    return sock.recv(1) == b'S'


STARTTLS = {
    'smtp': ('SMTP STARTTLS', _up_smtp),
    'imap': ('IMAP STARTTLS', _up_imap),
    'pop3': ('POP3 STLS', _up_pop3),
    'ftp': ('FTP AUTH TLS', _up_ftp),
    'ldap': ('LDAP StartTLS', _up_ldap),
    'rdp': ('RDP', _up_rdp),
    'postgres': ('PostgreSQL', _up_postgres),
}
STARTTLS_PORTS = {25: 'smtp', 587: 'smtp', 2525: 'smtp', 143: 'imap', 110: 'pop3', 21: 'ftp',
                  389: 'ldap', 3389: 'rdp', 5432: 'postgres'}
STARTTLS_SERVICES = {'smtp': 'smtp', 'submission': 'smtp', 'imap': 'imap', 'pop3': 'pop3', 'ftp': 'ftp',
                     'ldap': 'ldap', 'ms-wbt-server': 'rdp', 'postgresql': 'postgres'}


def _connect(host, port, timeout, starttls=None):
    """Open a TCP connection and, for a STARTTLS protocol, run its upgrade.
    Returns the socket, or None if the upgrade was refused."""
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    if starttls:
        try:
            ok = STARTTLS[starttls][1](sock)
        except (socket.timeout, OSError, IndexError, struct.error):
            ok = False
        if not ok:
            sock.close()
            return None
    return sock



def _ext(etype, body):
    return struct.pack('!HH', etype, len(body)) + body


def _vec16(items):
    data = b''.join(struct.pack('!H', i) for i in items)
    return struct.pack('!H', len(data)) + data


def build_client_hello(server_name, groups, key_shares):
    """groups: list of named-group ids for supported_groups.
    key_shares: list of (group, key_exchange bytes)."""
    exts = b''
    if server_name and not _is_ip_address(server_name):
        name = server_name.encode('idna') if not server_name.isascii() else server_name.encode()
        entry = b'\x00' + struct.pack('!H', len(name)) + name
        exts += _ext(0x0000, struct.pack('!H', len(entry)) + entry)
    exts += _ext(0x000A, _vec16(groups))
    exts += _ext(0x000B, b'\x01\x00')                                  # ec_point_formats: uncompressed
    exts += _ext(0x000D, _vec16(_SIG_ALGS))
    exts += _ext(0x002B, b'\x04\x03\x04\x03\x03')                      # supported_versions: 1.3, 1.2
    exts += _ext(0x002D, b'\x01\x01')                                  # psk_key_exchange_modes: psk_dhe_ke
    shares = b''.join(struct.pack('!HH', g, len(k)) + k for g, k in key_shares)
    exts += _ext(0x0033, struct.pack('!H', len(shares)) + shares)

    body = b'\x03\x03' + os.urandom(32)
    body += b'\x20' + os.urandom(32)                                   # legacy_session_id (middlebox compat)
    body += _vec16(_CIPHERS_TLS13 + _CIPHERS_TLS12)
    body += b'\x01\x00'                                                # compression: null
    body += struct.pack('!H', len(exts)) + exts
    hs = b'\x01' + struct.pack('!I', len(body))[1:] + body
    return b'\x16\x03\x01' + struct.pack('!H', len(hs)) + hs


def _recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _read_first_handshake(sock):
    """Read records until the first handshake message is complete.
    Returns ('handshake', bytes) / ('alert', (level, desc)) / ('closed', None)."""
    hs = b''
    total = 0
    while total < TLS_READ_LIMIT:
        hdr = _recv_exact(sock, 5)
        if len(hdr) < 5:
            return 'closed', None
        rtype, _ver, rlen = hdr[0], hdr[1:3], struct.unpack('!H', hdr[3:5])[0]
        payload = _recv_exact(sock, rlen)
        total += 5 + len(payload)
        if rtype == 0x15:
            return 'alert', (payload[0], payload[1]) if len(payload) >= 2 else (2, 0)
        if rtype != 0x16:
            return 'closed', None
        hs += payload
        if len(hs) >= 4:
            need = 4 + struct.unpack('!I', b'\x00' + hs[1:4])[0]
            if len(hs) >= need:
                return 'handshake', hs[:need]
    return 'closed', None


def parse_server_hello(msg):
    """-> dict(hrr, version, group, cipher) from a ServerHello handshake
    message, or None if it is not one."""
    if not msg or msg[0] != 0x02:
        return None
    p = 4
    legacy_version = struct.unpack('!H', msg[p:p + 2])[0]
    p += 2
    random = msg[p:p + 32]
    p += 32
    sid_len = msg[p]
    p += 1 + sid_len
    cipher = struct.unpack('!H', msg[p:p + 2])[0]
    p += 3                                                             # cipher + compression
    out = {'hrr': random == HRR_RANDOM, 'version': legacy_version, 'group': None, 'cipher': cipher}
    if p + 2 > len(msg):
        return out
    end = p + 2 + struct.unpack('!H', msg[p:p + 2])[0]
    p += 2
    while p + 4 <= min(end, len(msg)):
        etype, elen = struct.unpack('!HH', msg[p:p + 4])
        val = msg[p + 4:p + 4 + elen]
        p += 4 + elen
        if etype == 0x002B and len(val) >= 2:
            out['version'] = struct.unpack('!H', val[:2])[0]
        elif etype == 0x0033 and len(val) >= 2:
            # HRR: selected_group only; ServerHello: group + key_exchange
            out['group'] = struct.unpack('!H', val[:2])[0]
    return out


def _tls_probe(host, port, server_name, groups, key_shares, timeout, starttls=None):
    """-> ('hello', parsed) / ('alert', desc) / ('closed', None) / ('error', str)
    / ('nostarttls', None) when the plain-text protocol refused to switch to TLS."""
    try:
        sock = _connect(host, port, timeout, starttls)
        if sock is None:
            return 'nostarttls', None
        with sock:
            sock.sendall(build_client_hello(server_name, groups, key_shares))
            kind, data = _read_first_handshake(sock)
    except (socket.timeout, OSError) as e:
        return 'error', str(e)
    if kind == 'handshake':
        sh = parse_server_hello(data)
        return ('hello', sh) if sh else ('closed', None)
    if kind == 'alert':
        return 'alert', data[1]
    return 'closed', None


def probe_tls_pqc(host, port, timeout=None, starttls=None):
    """-> dict(tls13: True/False, supported: [group names], draft: [group
    names], preferred: group name or None, negotiated: name, large_hello:
    'ok' / 'pq' / 'failed' / None) or None if the port did not answer like a
    TLS server (or refused to switch to TLS)."""
    timeout = timeout or (STARTTLS_TIMEOUT if starttls else PROBE_TIMEOUT_SHORT * 2)
    probe = lambda groups, shares: _tls_probe(host, port, host, groups, shares, timeout, starttls)
    # 1) baseline: classical groups + every hybrid group, X25519 key share
    kind, res = probe([0x001D, 0x0017, 0x0018] + list(PQ_GROUPS), [(0x001D, os.urandom(32))])
    if kind != 'hello':
        logging.debug("[EASM] pqc: [%s:%s] baseline TLS probe -> %s %s", host, port, kind, res)
        return None
    out = {'tls13': res['version'] == 0x0304, 'supported': [], 'draft': [], 'preferred': None,
           'negotiated': GROUP_NAMES.get(res['group'], hex(res['group'])) if res['group'] else None,
           'large_hello': None}
    out['large_hello'] = _large_hello(probe)
    if not out['tls13']:
        return out
    if res['hrr'] and res['group'] in PQ_GROUPS:
        out['preferred'] = PQ_GROUPS[res['group']]
    # 2) one probe per hybrid / draft group, empty key share
    for gid, name in list(PQ_GROUPS.items()) + list(DRAFT_GROUPS.items()):
        kind, r = probe([gid], [])
        if kind == 'hello' and r['hrr'] and r['group'] == gid:
            (out['draft'] if gid in DRAFT_GROUPS else out['supported']).append(name)
    if out['preferred'] and out['preferred'] not in out['supported']:
        out['supported'].insert(0, out['preferred'])
    if out['large_hello'] == 'pq' and 'X25519MLKEM768' not in out['supported']:
        out['supported'].insert(0, 'X25519MLKEM768')
    return out


def _large_hello(probe):
    """Send the ClientHello a post-quantum browser sends (X25519MLKEM768 key
    share of 1216 bytes plus X25519 - about 1.5 KB, more than one TCP segment).
    -> 'pq' (server completed a hybrid ServerHello), 'ok' (answered normally),
    'failed' (timed out / reset twice while the normal-size ClientHello works)."""
    shares = [(0x11EC, MLKEM768_EK + os.urandom(32)), (0x001D, os.urandom(32))]
    groups = [0x11EC, 0x001D, 0x0017]
    for _ in range(2):
        kind, res = probe(groups, shares)
        if kind == 'hello':
            return 'pq' if (not res['hrr'] and res['group'] == 0x11EC) else 'ok'
        if kind == 'alert':
            return 'ok'          # the server read and rejected it: size is not the problem
    # confirm the normal-size ClientHello still works right now
    kind, _ = probe([0x001D, 0x0017, 0x0018], [(0x001D, os.urandom(32))])
    return 'failed' if kind == 'hello' else None


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------

PQ_SSH_KEX = {
    'mlkem768x25519-sha256': 'ML-KEM-768 + X25519',
    'sntrup761x25519-sha512': 'Streamlined NTRU Prime + X25519',
    'sntrup761x25519-sha512@openssh.com': 'Streamlined NTRU Prime + X25519',
    'mlkem768nistp256-sha256': 'ML-KEM-768 + ECDH P-256',
    'mlkem1024nistp384-sha384': 'ML-KEM-1024 + ECDH P-384',
}
DRAFT_SSH_KEX = {'sntrup4591761x25519-sha512@tinyssh.org'}


def parse_ssh_kex(output):
    """nmap ssh2-enum-algos output -> list of kex_algorithms."""
    kex, in_kex = [], False
    for line in (output or '').splitlines():
        s = line.strip()
        if s.startswith('kex_algorithms:'):
            in_kex = True
            continue
        if in_kex:
            if '_algorithms:' in s:   # next section, e.g. server_host_key_algorithms
                break
            if s:
                kex.append(s)
    return kex


# ---------------------------------------------------------------------------
# Certificates
# ---------------------------------------------------------------------------

# ML-DSA-44/65/87 (FIPS 204) OIDs 2.16.840.1.101.3.4.3.17-19, DER-encoded
_ML_DSA_OIDS = {bytes.fromhex('0609608648016503040311'): 'ML-DSA-44',
                bytes.fromhex('0609608648016503040312'): 'ML-DSA-65',
                bytes.fromhex('0609608648016503040313'): 'ML-DSA-87'}
NIST_DEPRECATE_112 = datetime(2030, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
NIST_DISALLOW_RSA_ECC = datetime(2035, 12, 31, 23, 59, 59, tzinfo=timezone.utc)


def _fetch_cert(host, port, timeout, starttls=None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        sock = _connect(host, port, STARTTLS_TIMEOUT if starttls else timeout, starttls)
        if sock is None:
            return None
        with sock:
            with ctx.wrap_socket(sock, server_hostname=None if _is_ip_address(host) else host) as ssock:
                return ssock.getpeercert(True)
    except Exception as e:
        logging.debug("[EASM] pqc: certificate fetch failed for [%s:%s]: %s", host, port, e)
        return None


def cert_key_info(der):
    """-> (label, security_bits or None, post_quantum bool, not_after) or None."""
    for oid, name in _ML_DSA_OIDS.items():
        if oid in der:
            return name, None, True, None
    if not HAVE_CRYPTOGRAPHY:
        return None
    try:
        cert = x509.load_der_x509_certificate(der, default_backend())
        key = cert.public_key()
    except Exception:
        return None
    not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    if isinstance(key, rsa.RSAPublicKey):
        bits = key.key_size
        sec = 112 if bits < 3072 else (128 if bits < 7680 else 192)
        return 'RSA-%d' % bits, sec, False, not_after
    if isinstance(key, ec.EllipticCurvePublicKey):
        bits = key.curve.key_size
        return 'ECDSA %s' % key.curve.name, bits // 2, False, not_after
    return type(key).__name__.replace('PublicKey', '').replace('_', ''), None, False, not_after


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

_CDN_PROVIDERS = ('cloudflare', 'akamai', 'fastly', 'imperva', 'incapsula', 'sucuri', 'stackpath', 'edgio', 'limelight', 'bunny', 'cdn77')
_EDGE_SERVICE = re.compile(r'cdn|cloudfront|front ?door|edge|accelerator|load ?balanc|waf', re.I)
_COMPUTE_SERVICE = re.compile(r'^(compute|ec2|vm|virtual machines?)$', re.I)


def _cloud(tags):
    provider = next((t.split(':', 1)[1] for t in tags or [] if t.startswith('CLOUD:') and t != 'CLOUD:unattributed'), None)
    service = next((t.split(':', 1)[1] for t in tags or [] if t.startswith('CLOUD_SERVICE:')), '')
    return provider, service


def is_edge(tags, issues=None):
    """True when the asset's TLS is (very likely) terminated by a CDN / WAF /
    cloud load-balancer edge rather than the origin server."""
    provider, service = _cloud(tags)
    if provider and any(c in provider.lower() for c in _CDN_PROVIDERS):
        return True
    if service and _EDGE_SERVICE.search(service):
        return True
    return any((i.get('twc_id') or '') == 'easm-waf-detected' for i in issues or [])


def _edge_note(tags):
    provider, service = _cloud(tags)
    if not provider or (service and _COMPUTE_SERVICE.match(service)):
        return ''        # plain cloud VM: the server itself is the place to fix it
    return (" The address is attributed to %s%s: if a CDN, load balancer or WAF terminates TLS in front of the service, this result describes that edge, which is where the change has to be made."
            % (provider, (' (%s)' % service) if service else ''))


def _large_hello_issue(host, port, label, asset_id):
    obj = '%s:%s' % (host, port)
    return _new_issue(
        'pqc-tls-large-hello-%s' % port, "TLS handshake fails with post-quantum-size ClientHello on port [%s]" % port,
        "The %s service on [%s] answers a normal-size TLS ClientHello, but twice failed to answer (timeout or connection reset) the larger ClientHello that post-quantum-capable clients send by default - an X25519MLKEM768 key share makes it about 1.5 KB, more than one TCP segment. "
        "Current Chrome, Edge and Firefox send this ClientHello, and many do not retry without it, so these clients may be unable to connect at all. This is usually caused by a middlebox - firewall, IPS, load balancer or legacy TLS terminator - that expects the whole ClientHello in one packet (see https://tldr.fail)." % (label, obj),
        RATING_MEDIUM, asset_id, ISSUE_TYPE_PQC, object_id=obj, object_meta='large ClientHello',
        remediation="Find the device that handles the TLS connection or inspects it on the way in (firewall / IPS TLS inspection, load balancer, WAF, the server itself) and upgrade it or apply the vendor fix for ClientHello messages split over several TCP segments. Confirm from a client with: openssl s_client -groups X25519MLKEM768 -connect %s (OpenSSL 3.5+) or a current browser. Re-run the scan to confirm." % obj)


def _tls_issues(host, port, res, tags, asset_id, label='TLS'):
    issues = []
    obj = '%s:%s' % (host, port)
    edge = _edge_note(tags)
    if res.get('large_hello') == 'failed':
        issues.append(_large_hello_issue(host, port, label, asset_id))
    if not res['tls13']:
        issues.append(_new_issue(
            'pqc-tls-no-tls13-%s' % port, "TLS 1.3 not supported on port [%s] - post-quantum key exchange not possible" % port,
            "The %s service on [%s] negotiated TLS 1.2 and does not support TLS 1.3. Hybrid post-quantum key exchange (ML-KEM) is only defined for TLS 1.3, so traffic to this service can be recorded today and decrypted later by a sufficiently capable quantum computer (\"harvest now, decrypt later\").%s" % (label, obj, edge),
            RATING_LOW, asset_id, ISSUE_TYPE_PQC, object_id=obj, object_meta='TLS 1.2',
            remediation="Enable TLS 1.3 on the service (or the CDN / load balancer in front of it), then enable the hybrid X25519MLKEM768 group - it is on by default in OpenSSL 3.5+, BoringSSL, Go 1.24+ and current CDN edges."))
        return issues

    if res['supported']:
        pref = ("and prefers it (it asked a client offering only an X25519 key share to retry with %s)" % res['preferred']) if res['preferred'] \
            else "but did not ask a client that sent only an X25519 key share to switch to it, so older clients still use classical key exchange; PQ-capable clients (current browsers) send a hybrid key share directly and get post-quantum protection"
        issues.append(_new_issue(
            'pqc-tls-hybrid-%s' % port, "Post-quantum (hybrid ML-KEM) TLS key exchange supported on port [%s]" % port,
            "The %s service on [%s] (TLS 1.3) supports hybrid post-quantum key exchange: %s, %s.%s" % (label, obj, ', '.join(res['supported']), pref, edge),
            RATING_INFO, asset_id, ISSUE_TYPE_PQC, object_id=obj, object_meta=', '.join(res['supported']),
            remediation="No action required. Keep the TLS library current and keep the hybrid groups enabled."))
        return issues

    if res['draft']:
        issues.append(_new_issue(
            'pqc-tls-draft-kyber-%s' % port, "Only obsolete pre-standard Kyber TLS key exchange supported on port [%s]" % port,
            "The %s service on [%s] (TLS 1.3) supports %s, a pre-standard Kyber draft group that clients are removing, but not the standardised hybrid ML-KEM groups (X25519MLKEM768). Current clients will fall back to classical key exchange.%s" % (label, obj, ', '.join(res['draft']), edge),
            RATING_LOW, asset_id, ISSUE_TYPE_PQC, object_id=obj, object_meta=', '.join(res['draft']),
            remediation="Upgrade the TLS library and enable X25519MLKEM768 (codepoint 0x11EC) in place of the draft Kyber group."))
        return issues

    issues.append(_new_issue(
        'pqc-tls-no-hybrid-%s' % port, "No post-quantum (hybrid ML-KEM) TLS key exchange on port [%s]" % port,
        "The %s service on [%s] (TLS 1.3) does not support any hybrid post-quantum key exchange group (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)%s. Its sessions are protected only by classical key exchange, so traffic recorded today could be decrypted later by a sufficiently capable quantum computer (\"harvest now, decrypt later\"). Not exploitable today; relevant for data that must stay confidential for years.%s"
        % (label, obj, (" and negotiated %s" % res['negotiated']) if res['negotiated'] else '', edge),
        RATING_LOW, asset_id, ISSUE_TYPE_PQC, object_id=obj, object_meta=res['negotiated'] or '',
        remediation="Enable the hybrid X25519MLKEM768 group: upgrade to OpenSSL 3.5+ (on by default), or the current release of BoringSSL / AWS-LC / Go (1.24+) / Java (24+) / nginx built against them, or turn on post-quantum TLS on the CDN / load balancer in front of the service. Keep classical groups enabled for older clients."))
    return issues


def _ssh_issues(host, port, kex, asset_id):
    obj = '%s:%s' % (host, port)
    pq = [k for k in kex if k in PQ_SSH_KEX]
    draft = [k for k in kex if k in DRAFT_SSH_KEX]
    if pq:
        return [_new_issue(
            'pqc-ssh-hybrid-%s' % port, "Post-quantum SSH key exchange supported on port [%s]" % port,
            "The SSH server on [%s] offers post-quantum hybrid key exchange: %s." % (obj, ', '.join('%s (%s)' % (k, PQ_SSH_KEX[k]) for k in pq)),
            RATING_INFO, asset_id, ISSUE_TYPE_PQC, object_id=obj, object_meta=', '.join(pq),
            remediation="No action required. Make sure clients and any KexAlgorithms overrides keep these algorithms first.")]
    # kex-strict-* / ext-info-* are protocol signals, not key exchange methods
    real = [k for k in kex if not k.startswith(('kex-strict-', 'ext-info-'))]
    extra = (" It only offers the obsolete pre-standard %s, which current clients do not use." % ', '.join(draft)) if draft else ""
    return [_new_issue(
        'pqc-ssh-no-pq-kex-%s' % port, "No post-quantum SSH key exchange on port [%s]" % port,
        "The SSH server on [%s] offers only classical key exchange (%s). SSH sessions recorded today could be decrypted later by a sufficiently capable quantum computer (\"harvest now, decrypt later\"), exposing everything sent over them, including credentials and file transfers.%s"
        % (obj, ', '.join(real[:6]) + (', ...' if len(real) > 6 else ''), extra),
        RATING_LOW, asset_id, ISSUE_TYPE_PQC, object_id=obj,
        remediation="Upgrade OpenSSH: 9.0+ offers sntrup761x25519-sha512 by default and 10.0+ makes mlkem768x25519-sha256 the default. If KexAlgorithms is set explicitly in sshd_config, add mlkem768x25519-sha256 and sntrup761x25519-sha512 to the front of the list. Better still, do not expose SSH to the internet.")]


def _cert_issues(host, port, info, asset_id, now):
    if not info:
        return []
    label, sec, pq, not_after = info
    obj = '%s:%s' % (host, port)
    if pq:
        return [_new_issue(
            'pqc-cert-mldsa-%s' % port, "Post-quantum (ML-DSA) certificate on port [%s]" % port,
            "The certificate presented on [%s] uses %s, a post-quantum signature algorithm (FIPS 204)." % (obj, label),
            RATING_INFO, asset_id, ISSUE_TYPE_PQC, object_id=obj, object_meta=label,
            remediation="No action required.")]
    if not_after is None or not_after < now:
        return []
    if not_after > NIST_DISALLOW_RSA_ECC:
        why = "after 2035, when NIST IR 8547 disallows RSA and elliptic-curve signatures altogether"
    elif sec is not None and sec <= 112 and not_after > NIST_DEPRECATE_112:
        why = "after 2030, when NIST IR 8547 deprecates 112-bit-security keys such as RSA-2048"
    else:
        return []
    return [_new_issue(
        'pqc-cert-long-lived-%s' % port, "Certificate with quantum-vulnerable key valid %s on port [%s]" % ('beyond 2035' if 'after 2035' in why else 'beyond 2030', port),
        "The certificate presented on [%s] uses a %s key and is valid until %s, %s. Long-lived certificates and the CAs behind them are the slowest part of a post-quantum migration." % (obj, label, not_after.date().isoformat(), why),
        RATING_LOW, asset_id, ISSUE_TYPE_PQC, object_id=obj, object_meta='%s until %s' % (label, not_after.date().isoformat()),
        remediation="Shorten the certificate lifetime (public TLS certificates are moving to under 100 days), and plan to reissue it from a CA with a post-quantum (ML-DSA) or larger-key chain before those dates. For a private CA, include its root and intermediate certificates in the PQC migration plan.")]


def _tls_targets(host_result):
    """[(port, starttls protocol or None)]: direct TLS ports first, then open
    ports that speak a protocol with a STARTTLS-style upgrade."""
    out = [(p, None) for p in _get_tls_candidate_ports(host_result)]
    for p in (host_result or {}).get('ports') or []:
        proto = STARTTLS_SERVICES.get((p.get('service') or '').lower()) or STARTTLS_PORTS.get(p['port'])
        if proto and (p.get('protocol') or 'tcp') == 'tcp':
            out.append((p['port'], proto))
    return out


def check_pqc(host, host_result, tags, asset_id, args=None):
    """PQC readiness findings for one host: TLS key exchange and certificate
    key per TLS port, SSH key exchange per SSH port. Adds PQC_KEX:<group>
    tags for every post-quantum group / algorithm found."""
    if getattr(args, 'no_pqc_check', False):
        return []
    issues = []
    now = datetime.now(timezone.utc)
    done = set()
    for port, starttls in _tls_targets(host_result):
        if port in done:
            continue
        res = probe_tls_pqc(host, port, starttls=starttls)
        if res is None:
            continue
        done.add(port)
        label = STARTTLS[starttls][0] if starttls else 'TLS'
        issues.extend(_tls_issues(host, port, res, tags, asset_id, label))
        for g in res['supported']:
            if 'PQC_KEX:' + g not in tags:
                tags.append('PQC_KEX:' + g)
        der = _fetch_cert(host, port, PROBE_TIMEOUT_SHORT * 2, starttls)
        if der:
            issues.extend(_cert_issues(host, port, cert_key_info(der), asset_id, now))
        logging.info("[EASM] %s:%s PQC %s: tls13=%s supported=%s preferred=%s large_hello=%s",
                     host, port, label, res['tls13'], res['supported'] or '-', res['preferred'] or '-', res['large_hello'])
    for p in (host_result or {}).get('ports') or []:
        kex = p.get('ssh_kex')
        if kex:
            issues.extend(_ssh_issues(host, p['port'], kex, asset_id))
            for k in kex:
                if k in PQ_SSH_KEX and 'PQC_KEX:' + k not in tags:
                    tags.append('PQC_KEX:' + k)
    return issues


# ---------------------------------------------------------------------------
# Per-domain readiness summary
# ---------------------------------------------------------------------------
_TLS_RESULT = re.compile(r'^easm-pqc-tls-(hybrid|no-hybrid|draft-kyber|no-tls13)-\d+$')
_SSH_RESULT = re.compile(r'^easm-pqc-ssh-(hybrid|no-pq-kex)-\d+$')


def _pct(a, b):
    return ('%d%%' % round(100.0 * a / b)) if b else 'n/a'


def readiness_summary(assets):
    """Add one 'PQC readiness' finding per assessed root domain (on the
    domain's primary / root asset), aggregating the per-endpoint PQC findings
    of every asset of that domain."""
    groups, order = {}, []
    for a in assets or []:
        roots = [t.split(':', 1)[1] for t in a.get('tags') or [] if t.startswith('EASM_ROOT_DOMAIN:')] or [None]
        for rd in roots:
            if rd not in groups:
                groups[rd] = []
                order.append(rd)
            groups[rd].append(a)
    added = []
    for rd in order:
        members = groups[rd]
        anchor = next((a for a in members if a.get('id') == rd), None) or \
            next((a for a in members if 'EASM_PRIMARY' in (a.get('tags') or [])), members[0])
        tls, ssh, gaps, broken, certs = [], [], [], [], []
        for a in members:
            edge = is_edge(a.get('tags'), a.get('config_issues'))
            for i in a.get('config_issues') or []:
                tid = i.get('twc_id') or ''
                m = _TLS_RESULT.match(tid)
                if m:
                    tls.append((m.group(1), edge))
                    if m.group(1) != 'hybrid':
                        gaps.append('%s (%s)' % (i.get('object_id'), m.group(1).replace('-', ' ')))
                    continue
                m = _SSH_RESULT.match(tid)
                if m:
                    ssh.append(m.group(1))
                    if m.group(1) != 'hybrid':
                        gaps.append('%s (SSH, no PQ kex)' % i.get('object_id'))
                    continue
                if tid.startswith('easm-pqc-tls-large-hello-'):
                    broken.append(i.get('object_id'))
                elif tid.startswith('easm-pqc-cert-long-lived-'):
                    certs.append(i.get('object_id'))
        if not tls and not ssh:
            continue
        t_ok = sum(1 for r, _ in tls if r == 'hybrid')
        e_all = [r for r, e in tls if e]
        o_all = [r for r, e in tls if not e]
        s_ok = ssh.count('hybrid')
        name = rd or anchor.get('id')
        lines = [
            "Post-quantum readiness of %s across %d asset(s) assessed in this scan:" % (name, len(members)),
            "- TLS endpoints with hybrid ML-KEM key exchange: %d of %d (%s)" % (t_ok, len(tls), _pct(t_ok, len(tls))),
            "  - behind a CDN / WAF / load-balancer edge: %d of %d; origin servers (self-hosted or cloud VM): %d of %d"
            % (e_all.count('hybrid'), len(e_all), o_all.count('hybrid'), len(o_all)),
            "- SSH servers with post-quantum key exchange: %d of %d (%s)" % (s_ok, len(ssh), _pct(s_ok, len(ssh))),
            "- Endpoints that fail with a post-quantum-size TLS ClientHello: %d" % len(broken),
            "- Certificates with quantum-vulnerable keys valid beyond 2030 / 2035: %d" % len(certs),
        ]
        if broken:
            lines.append("Broken for post-quantum clients (fix first): " + ', '.join(broken))
        if gaps:
            lines.append("Endpoints without post-quantum key exchange: " + ', '.join(gaps[:50]) + (' ...' if len(gaps) > 50 else ''))
        lines.append("Each endpoint has its own Post-Quantum Cryptography finding with details and remediation. "
                     "Counts cover only the ports reachable from the internet during this scan.")
        issue = _new_issue(
            'pqc-readiness-%s' % name, "Post-quantum readiness: %d of %d TLS and %d of %d SSH endpoints protected [%s]"
            % (t_ok, len(tls), s_ok, len(ssh), name),
            '\n'.join(lines), RATING_INFO, anchor.get('id'), ISSUE_TYPE_PQC, object_id=name,
            object_meta='TLS %s, SSH %s' % (_pct(t_ok, len(tls)), _pct(s_ok, len(ssh))))
        anchor.setdefault('config_issues', []).append(issue)
        added.append(issue)
    return added
