"""Post-quantum cryptography (PQC) readiness checks for Linux / macOS hosts
(twigs host mode: linux / host_list).

  * System crypto libraries - capability, not version tables: does the
    system OpenSSL offer ML-KEM (`openssl list -kem-algorithms`, 3.5+ or an
    ML-KEM provider), does the OpenSSH client offer a post-quantum key
    exchange (`ssh -Q kex`), does GnuTLS list an ML-KEM group?
  * The host's own TLS services: every TCP port the host listens on is
    probed with twigs.easm.pqc's TLS 1.3 ClientHello probe (hybrid ML-KEM
    support / preference, TLS 1.3 availability, certificate key). This covers
    internal services the EASM scan never sees. Ports bound only to loopback
    are probed only when scanning the local machine.

The SSH server's post-quantum key exchange is reported by the ssh audit
(linux.run_ssh_audit, ssh-audit >= 3.3.0). Findings use the 'Post-Quantum Cryptography' type and
the same rules as EASM: LOW when missing, INFO when present.
"""
import re
import logging
from datetime import datetime, timezone

from . import utils
from .easm import pqc
from .easm.constants import RATING_INFO, RATING_LOW, ISSUE_TYPE_PQC

MAX_PROBE_PORTS = 64
SKIP_PORTS = {22}          # SSH: covered by the ssh audit


def _issue(twc_id, title, details, rating, assetid, object_id, object_meta='', remediation=None):
    if remediation:
        details = details.rstrip() + ' Remediation: ' + remediation
    return {'twc_id': twc_id, 'twc_title': title, 'details': details, 'rating': rating,
            'asset_id': assetid, 'object_id': object_id, 'object_meta': object_meta, 'type': ISSUE_TYPE_PQC}


def _strip_easm(issues):
    for i in issues:
        if i['twc_id'].startswith('easm-'):
            i['twc_id'] = i['twc_id'][len('easm-'):]
        i.pop('cve', None)
    return issues


def _run(args, host, cmd):
    out = utils.run_cmd_on_host(args, host, [cmd], logging_enabled=False)
    return out.strip() if out else ''


# ---------------------------------------------------------------------------
# Libraries
# ---------------------------------------------------------------------------

def check_libraries(args, host, assetid):
    issues = []
    ver = _run(args, host, 'openssl version 2>/dev/null')
    if ver:
        kems = _run(args, host, 'openssl list -kem-algorithms 2>/dev/null')
        mlkem = sorted(set(m.upper() for m in re.findall(r'(?:X25519|SecP256r1|SecP384r1)?MLKEM\d+|ML-KEM-\d+', kems, re.I)))
        if mlkem:
            issues.append(_issue(
                'pqc-host-openssl-mlkem', "System OpenSSL supports post-quantum ML-KEM",
                "The system OpenSSL [%s] offers ML-KEM (%s). Services using the system library can negotiate hybrid post-quantum TLS key exchange; OpenSSL 3.5+ enables X25519MLKEM768 by default." % (ver, ', '.join(mlkem)),
                RATING_INFO, assetid, 'openssl', ver, remediation="No action required."))
        else:
            issues.append(_issue(
                'pqc-host-openssl-no-mlkem', "System OpenSSL lacks post-quantum ML-KEM support",
                "The system OpenSSL [%s] does not offer ML-KEM, so TLS services and clients on this host that use the system library cannot negotiate post-quantum key exchange. Their traffic can be recorded today and decrypted later by a sufficiently capable quantum computer (\"harvest now, decrypt later\"). Services that bundle their own TLS library (Go, Java, Node.js, BoringSSL-based software) are tested separately by the TLS service probe." % ver,
                RATING_LOW, assetid, 'openssl', ver,
                remediation="Move to an OS release that ships OpenSSL 3.5 or later (hybrid ML-KEM groups are enabled by default), or install a vendor-supported ML-KEM provider. Restart TLS services afterwards."))

    kex = _run(args, host, 'ssh -Q kex 2>/dev/null')
    if kex:
        algos = kex.split()
        pq = [a for a in algos if a in pqc.PQ_SSH_KEX]
        sshv = _run(args, host, 'ssh -V 2>&1') or 'OpenSSH client'
        if pq:
            issues.append(_issue(
                'pqc-host-ssh-client-pq', "OpenSSH client supports post-quantum key exchange",
                "The SSH client [%s] supports %s, so outbound SSH / SCP / git-over-SSH sessions from this host are post-quantum protected when the server supports it too." % (sshv, ', '.join(pq)),
                RATING_INFO, assetid, 'ssh', sshv, remediation="No action required."))
        else:
            issues.append(_issue(
                'pqc-host-ssh-client-no-pq', "OpenSSH client lacks post-quantum key exchange",
                "The SSH client [%s] supports no post-quantum key exchange, so outbound SSH / SCP / git-over-SSH sessions from this host (automation, backups, deployments) use classical key exchange even with servers that support post-quantum, and could be decrypted later (\"harvest now, decrypt later\")." % sshv,
                RATING_LOW, assetid, 'ssh', sshv,
                remediation="Upgrade OpenSSH: 9.0+ supports sntrup761x25519-sha512 and 10.0+ uses mlkem768x25519-sha256 by default. Check that any KexAlgorithms line in ssh_config does not remove them."))

    groups = _run(args, host, 'gnutls-cli --list 2>/dev/null | grep -i "^Groups"')
    if groups:
        if re.search(r'MLKEM', groups, re.I):
            issues.append(_issue(
                'pqc-host-gnutls-mlkem', "GnuTLS supports post-quantum ML-KEM",
                "The system GnuTLS lists hybrid ML-KEM groups: %s." % groups, RATING_INFO, assetid, 'gnutls', '',
                remediation="No action required."))
        else:
            issues.append(_issue(
                'pqc-host-gnutls-no-mlkem', "GnuTLS lacks post-quantum ML-KEM support",
                "The system GnuTLS offers no ML-KEM group (%s), so software using GnuTLS on this host cannot negotiate post-quantum TLS key exchange." % groups,
                RATING_LOW, assetid, 'gnutls', '',
                remediation="Upgrade to a GnuTLS release with ML-KEM support as shipped by the OS vendor."))
    return issues


# ---------------------------------------------------------------------------
# Listening TLS services
# ---------------------------------------------------------------------------

def parse_listeners(text):
    """`ss -tln` or `netstat -tln` output -> sorted [(address, port)]."""
    out = set()
    for line in (text or '').splitlines():
        line = line.strip()
        if not line.startswith(('LISTEN', 'tcp')):
            continue
        cols = line.split()
        # ss: State Recv-Q Send-Q Local Peer ; netstat: Proto Recv-Q Send-Q Local Foreign State
        if len(cols) < 4:
            continue
        local = cols[3]
        if line.startswith('tcp') and len(cols) >= 6 and cols[5] != 'LISTEN':
            continue
        addr, _, port = local.rpartition(':')
        if not port.isdigit():
            continue
        out.add((addr.strip('[]').split('%')[0] or '*', int(port)))
    return sorted(out, key=lambda x: (x[1], x[0]))


def _is_loopback(addr):
    return addr.startswith('127.') or addr in ('::1', 'localhost')


def probe_targets(listeners, host):
    """-> sorted [(target_address, port)] to probe from the scanner."""
    remote = host.get('remote', False)
    hostname = host['hostname']
    targets = {}
    for addr, port in listeners:
        if port in SKIP_PORTS:
            continue
        if _is_loopback(addr):
            if remote:
                continue                    # not reachable from the scanner
            target = '127.0.0.1' if addr.startswith('127.') else '::1'
        elif addr in ('*', '0.0.0.0', '::', '::ffff:0.0.0.0'):
            target = hostname
        else:
            target = addr
        targets.setdefault(port, target)  # one probe per port
    return sorted(((t, p) for p, t in targets.items()), key=lambda x: x[1])[:MAX_PROBE_PORTS]


def check_tls_services(args, host, assetid):
    text = _run(args, host, 'ss -tln 2>/dev/null || netstat -tln 2>/dev/null')
    targets = probe_targets(parse_listeners(text), host)
    if not targets:
        return []
    issues, now = [], datetime.now(timezone.utc)
    for target, port in targets:
        try:
            res = pqc.probe_tls_pqc(target, port)
        except Exception as e:
            logging.debug("PQC TLS probe failed for [%s:%s]: %s", target, port, e)
            continue
        if res is None:
            continue                         # not a TLS service
        label = host['hostname']
        found = pqc._tls_issues(label, port, res, [], assetid)
        der = pqc._fetch_cert(target, port, pqc.PROBE_TIMEOUT_SHORT * 2)
        if der:
            found.extend(pqc._cert_issues(label, port, pqc.cert_key_info(der), assetid, now))
        if _is_loopback(target):
            for i in found:
                i['details'] = i['details'].replace(' Remediation:', ' The service listens on loopback only (not reachable from the network); its traffic stays on the host. Remediation:', 1)
        issues.extend(found)
        logging.info("PQC TLS [%s:%s]: tls13=%s supported=%s", target, port, res['tls13'], res['supported'] or '-')
    return _strip_easm(issues)


def run_pqc_checks(args, host, assetid):
    logging.info("Running post-quantum cryptography readiness checks for [%s]", host['hostname'])
    issues = []
    for fn in (check_libraries, check_tls_services):
        try:
            issues.extend(fn(args, host, assetid))
        except Exception as e:
            logging.error("PQC check %s failed for [%s]: %s", fn.__name__, host['hostname'], e)
    return issues
