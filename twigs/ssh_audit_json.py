"""Runs ssh-audit (the PyPI 'ssh-audit' package, >= 3.3.0) with JSON output
and turns the result into twigs config issues, plus a post-quantum key
exchange verdict.

Used by linux.run_ssh_audit (twigs linux and twigs nmap). If the package is
not installed no SSH checks run and an error is logged.

Notes on ssh-audit v3 behaviour relied on here:
  * --skip-rate-test is always passed: by default v3 opens dozens of
    connections in a fraction of a second to test DHEat DoS throttling,
    which looks like an attack to IDS / abuse-reporting sensors.
  * v3 no longer reports version-based CVEs (its JSON 'cves' is always
    empty); the backend maps the inventoried OpenSSH version to CVEs. The
    Terrapin attack (CVE-2023-48795) is still detected - as warnings on the
    affected algorithms - and is raised here as its own CVE issue.
  * v3 labels post-quantum hybrid key exchanges but does not flag their
    absence, so the PQC verdict comes from twigs.easm.pqc.
"""
import sys
import json
import logging
import importlib.util
import subprocess

from . import utils
from . import ssh_audit_kb

SSH_AUDIT_TIMEOUT = 120
_TITLES = {
    'kex': 'ssh-audit: Unsafe key exchange - %s',
    'key': 'ssh-audit: Unsafe key - %s',
    'enc': 'ssh-audit: Unsafe encryption - %s',
    'mac': 'ssh-audit: Unsafe mac algorithm - %s',
}
TERRAPIN = 'CVE-2023-48795'


MIN_VERSION = '3.3.0'


def _vtuple(v):
    return tuple(int(x) for x in v.split('.')[:3] if x.isdigit())


def available():
    """True if ssh-audit >= MIN_VERSION is installed."""
    if importlib.util.find_spec('ssh_audit') is None:
        return False
    try:
        from importlib.metadata import version
        return _vtuple(version('ssh-audit')) >= _vtuple(MIN_VERSION)
    except Exception:
        return False


def run(ip, port=22, timeout=SSH_AUDIT_TIMEOUT):
    """-> parsed ssh-audit JSON dict, or None."""
    cmd = [sys.executable, '-m', 'ssh_audit', '-j', '--skip-rate-test', '-p', str(port), ip]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
    except Exception as e:
        logging.error("Error running ssh audit against [%s:%s]: %s", ip, port, e)
        return None
    # non-zero exit codes also mean "warnings / failures found"; parse regardless
    try:
        return json.loads(proc.stdout.decode('utf-8', 'replace'))
    except ValueError:
        logging.error("ssh audit against [%s:%s] returned no usable output (exit code %s)", ip, port, proc.returncode)
        return None


def issues_from_json(data, assetid, ip, port=22):
    product, version, software = ssh_audit_kb.software_info(data.get('banner'))

    # recommendations: {level: {'del'|'chg'|'add': {cat: [{'name':..,'notes':..}]}}}
    recs = {}
    for level in (data.get('recommendations') or {}).values():
        for action, cats in (level or {}).items():
            if action == 'add':
                continue        # nothing to attach to; PQ kex additions are covered by the PQC issue
            for cat, entries in (cats or {}).items():
                for e in entries or []:
                    verb = 'remove %s' if action == 'del' else 'change %s'
                    text = (verb % e.get('name')) + ((' (%s)' % e['notes']) if e.get('notes') else '')
                    recs.setdefault((cat, e.get('name')), []).append(text)

    issues, removals, terrapin_algos = [], {}, []
    for cat in ('kex', 'key', 'enc', 'mac'):
        for a in data.get(cat) or []:
            name = a.get('algorithm')
            notes = a.get('notes') or {}
            fail, warn = notes.get('fail') or [], notes.get('warn') or []
            if ssh_audit_kb.is_terrapin(fail + warn):
                terrapin_algos.append(name)
            if not name or not (fail or warn):
                continue
            removals.setdefault(cat, []).append(name)
            issues.append({
                'twc_id': 'ssh-audit-%s-%s' % (cat, name),
                'twc_title': _TITLES[cat] % name,
                'details': ssh_audit_kb.details(cat, name, fail + warn, ip, port, data.get('banner'),
                                                recs.get((cat, name)), a.get('keysize')),
                'rating': '4' if fail else '3',
                'object_id': name,
                'asset_id': assetid,
                'object_meta': software,
                'type': 'SSH',
            })

    if terrapin_algos:
        _, text = ssh_audit_kb.explain(['terrapin'])[0]
        fixed = product == 'openssh' and version is not None and version >= (9, 6)
        issues.append({
            'twc_id': 'ssh-audit: ' + TERRAPIN,
            'twc_title': 'ssh-audit: ' + TERRAPIN,
            'details': (
                "%s\n\nThe SSH server on %s:%s (%s) is exposed to the Terrapin attack (prefix truncation, CVSS 5.9) through: %s.\n\n%s\n\n"
                "Remediation:\n1. Upgrade the SSH server to a release with strict key exchange (OpenSSH 9.6 or later, or the vendor's patched package)%s, and upgrade SSH clients too - the protection only applies when both sides support it.\n"
                "2. Until all clients are upgraded, stop offering the affected algorithms, e.g. in sshd_config: Ciphers -chacha20-poly1305@openssh.com and remove *-etm@openssh.com MACs only if CBC ciphers are also enabled (better: remove the CBC ciphers).\n"
                "3. Reload sshd and re-run the scan.\n\nReference: https://terrapin-attack.com\n\nCVSS Score 5.9"
                % (TERRAPIN, ip, port, software, ', '.join(terrapin_algos), text,
                   ' - this server already reports such a version, so the remaining exposure comes from clients without strict key exchange' if fixed else '')),
            'rating': utils.get_rating('5.9'),
            'asset_id': assetid,
            'object_id': ip,
            'object_meta': software,
            'type': 'SSH',
        })

    snippet = ssh_audit_kb.hardening_snippet(removals, product, version)
    if snippet:
        count = sum(len(v) for v in removals.values())
        issues.append({
            'twc_id': 'ssh-audit-hardening-config',
            'twc_title': 'ssh-audit: Recommended sshd_config hardening',
            'details': (
                "ssh-audit flagged %d algorithm(s) offered by the SSH server on %s:%s (%s); each has its own finding with the reasons. "
                "All of them can be removed in one change by adding these lines to /etc/ssh/sshd_config, or to a drop-in such as /etc/ssh/sshd_config.d/10-hardening.conf that is read before any other setting of the same keywords:\n\n%s\n\n"
                "Then run: sshd -t && sshd -T | grep -Ei '^(kexalgorithms|hostkeyalgorithms|ciphers|macs)' to check the effective lists, and systemctl reload sshd (\"ssh\" on Debian / Ubuntu). "
                "If ECDSA / DSA host key algorithms are removed, also remove their HostKey lines. Test a representative set of clients first: very old clients may only support some of the removed algorithms. "
                "Hardening guides per OS: https://www.ssh-audit.com/hardening_guides.html"
                % (count, ip, port, software, snippet)),
            'rating': '1',
            'asset_id': assetid,
            'object_id': ip,
            'object_meta': software,
            'type': 'SSH',
        })

    issues.extend(pqc_issues([a.get('algorithm') for a in data.get('kex') or [] if a.get('algorithm')], assetid, ip, port))
    return issues


def pqc_issues(kex_names, assetid, ip, port=22):
    """Post-quantum SSH key exchange verdict (twigs.easm.pqc rules), with
    host-mode issue ids (no 'easm-' prefix)."""
    if not kex_names:
        return []
    from .easm.pqc import _ssh_issues
    issues = _ssh_issues(ip, port, kex_names, assetid)
    for i in issues:
        if i['twc_id'].startswith('easm-'):
            i['twc_id'] = i['twc_id'][len('easm-'):]
    return issues
