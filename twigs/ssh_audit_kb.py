"""Explanations and remediation for ssh-audit findings.

ssh-audit (>= 3.3.0) describes each weak algorithm with one or more short
notes from a fixed set (ssh_audit/ssh2_kexdb.py: FAIL_* / WARN_* plus a few
dynamic ones such as the Terrapin warning). This module maps those notes to
a fuller explanation of the risk, and builds remediation text for the SSH
server that was found (OpenSSH sshd_config directives with the version-aware
"-algorithm" removal syntax, Dropbear and other servers in general terms),
plus how to verify the change and what can break.

Used by twigs.ssh_audit_json to compose issue details.
"""
import re

# ---------------------------------------------------------------------------
# Notes -> (short label, explanation of the risk)
# Matched in order with re.search on the lowercased note; first match wins.
# ---------------------------------------------------------------------------
NOTE_KB = [
    (r'terrapin|cve-2023-48795', 'Terrapin (CVE-2023-48795)',
     "With this algorithm a man-in-the-middle can silently delete messages at the start of the encrypted channel (prefix truncation), for example to strip the extension negotiation that turns on keystroke-timing protection or stronger signature algorithms. "
     "It is fixed by \"strict key exchange\" (OpenSSH 9.6+, marked by kex-strict-*-v00@openssh.com), which must be supported by BOTH client and server; until every client supports it, the server should not offer the affected cipher / MAC combinations."),
    (r'backdoored by the u\.s\. national security agency', 'NIST P-curves',
     "The NIST P-256/384/521 curves were generated from unexplained seed values, so some cryptographers do not trust them, and they are easier to implement insecurely (invalid-curve and timing attacks) than Curve25519. "
     "No practical break is known. Curve25519-based algorithms are the conservative choice; keep the NIST curves only where a policy requires them (e.g. FIPS 140 mode)."),
    (r'sha-1', 'SHA-1',
     "SHA-1 is broken: practical collisions (SHAttered, 2017) and chosen-prefix collisions (SHA-1 is a Shambles, 2020) have been demonstrated. Signatures and key-exchange hashes built on SHA-1 no longer give the assurance they were designed for, and NIST disallows SHA-1 for digital signatures."),
    (r'md5', 'MD5',
     "MD5 is completely broken: collisions can be produced in seconds on ordinary hardware."),
    (r'ripemd', 'RIPEMD',
     "RIPEMD-160 is obsolete, rarely reviewed, and not approved by NIST; modern SHA-2 based alternatives are available everywhere."),
    (r'logjam', 'Logjam',
     "The key exchange uses a small, widely shared Diffie-Hellman group that an attacker with enough resources can precompute against (the Logjam attack), after which individual sessions can be broken quickly."),
    (r'1024-bit modulus', '1024-bit Diffie-Hellman / RSA',
     "A 1024-bit modulus (about 80-bit security) is within reach of well-resourced attackers; NIST disallowed it years ago. Recorded sessions or signatures relying on it should be considered breakable."),
    (r'2048-bit modulus', '2048-bit modulus (112-bit security)',
     "A 2048-bit modulus gives only 112-bit security, below today's 128-bit target. NIST IR 8547 deprecates 112-bit security after 2030. Not breakable today, but it should be phased out."),
    (r'small \d+-bit modulus|small ecc modulus', 'Small key / modulus',
     "The key or group is smaller than current recommendations, which reduces the work an attacker needs to break it."),
    (r'government entity|untrusted algorithm', 'Untrusted algorithm',
     "The algorithm was designed in secret by a government agency and has not had open, independent cryptanalysis."),
    (r'3des', '3DES',
     "3DES has a 64-bit block size (Sweet32 birthday attacks after tens of GB on one connection) and is deprecated by NIST since 2023."),
    (r'rc4|arcfour', 'RC4',
     "RC4 has strong keystream biases that allow plaintext recovery; it is prohibited for TLS (RFC 7465) and disabled in OpenSSH since 7.2."),
    (r'\bdes\b|broken des', 'DES',
     "Single DES uses a 56-bit key and can be brute-forced in hours."),
    (r'blowfish|cast cipher|idea cipher|seed cipher|serpent|rijndael', 'Legacy cipher',
     "A legacy or non-standard cipher with a small block size or little modern review; removed from OpenSSH's defaults long ago."),
    (r'no encryption', 'No encryption / integrity',
     "The algorithm provides no encryption or integrity protection at all: traffic using it can be read and modified."),
    (r'64-bit block size', '64-bit block cipher (Sweet32)',
     "Ciphers with a 64-bit block size are vulnerable to birthday attacks (Sweet32) once a single connection carries tens of gigabytes, e.g. long-running tunnels or large transfers."),
    (r'weak cipher mode', 'CBC mode',
     "CBC-mode ciphers in SSH allow plaintext-recovery attacks (CVE-2008-5161) and are affected by Terrapin when combined with Encrypt-then-MAC. CTR and GCM modes, or chacha20-poly1305, avoid this."),
    (r'encrypt-and-mac', 'Encrypt-and-MAC',
     "With these MACs SSH computes the MAC over the plaintext (encrypt-and-MAC), which has enabled plaintext-recovery attacks against the SSH packet format. The \"-etm@openssh.com\" variants (encrypt-then-MAC) authenticate the ciphertext instead and are supported by every current client."),
    (r'64-bit tag', '64-bit MAC tag',
     "A 64-bit MAC tag leaves more room for forgery attempts than the 128-bit+ tags of modern MACs."),
    (r'96-bit tag', '96-bit MAC tag',
     "A 96-bit MAC tag is shorter than modern recommendations (128 bits or more)."),
    (r'random number generator could reveal the key', 'Nonce-sensitive signatures (ECDSA / DSA)',
     "ECDSA and DSA signatures need a fresh secret random number for every signature; a weak or biased random number generator leaks the private host key (as happened with the PlayStation 3 and several embedded devices). Ed25519 derives its nonce deterministically and is not exposed to this."),
    (r'experimental', 'Experimental algorithm',
     "The algorithm is experimental and not standardised."),
    (r'unproven|unknown algorithm', 'Unknown / unproven algorithm',
     "ssh-audit does not recognise this algorithm or considers it unproven, so its security cannot be assessed."),
]

# ---------------------------------------------------------------------------
# Category -> how it is configured
# ---------------------------------------------------------------------------
CATEGORY = {
    'kex': {'word': 'key exchange algorithm', 'directive': 'KexAlgorithms', 'query': 'kex',
            'good': 'mlkem768x25519-sha256, sntrup761x25519-sha512, curve25519-sha256, diffie-hellman-group16-sha512, diffie-hellman-group18-sha512'},
    'key': {'word': 'host key algorithm', 'directive': 'HostKeyAlgorithms', 'query': 'key',
            'good': 'ssh-ed25519, rsa-sha2-512, rsa-sha2-256 (with an RSA host key of 3072 bits or more)'},
    'enc': {'word': 'cipher', 'directive': 'Ciphers', 'query': 'cipher',
            'good': 'chacha20-poly1305@openssh.com, aes256-gcm@openssh.com, aes128-gcm@openssh.com, aes256-ctr, aes192-ctr, aes128-ctr'},
    'mac': {'word': 'MAC algorithm', 'directive': 'MACs', 'query': 'mac',
            'good': 'hmac-sha2-512-etm@openssh.com, hmac-sha2-256-etm@openssh.com, umac-128-etm@openssh.com'},
}

# Algorithm-specific remarks (exact name -> text)
ALGO_NOTES = {
    'ssh-rsa': "Only the SHA-1 signature scheme named \"ssh-rsa\" is the problem, not the RSA host key itself: the same key keeps working with rsa-sha2-256 / rsa-sha2-512 (RFC 8332). OpenSSH 8.8 and later disable ssh-rsa signatures by default, so upgrading also fixes this.",
    'ecdsa-sha2-nistp256': "Prefer an Ed25519 host key. If the ECDSA host key is no longer offered, also remove its HostKey line (e.g. /etc/ssh/ssh_host_ecdsa_key) so the key is not loaded.",
    'ecdsa-sha2-nistp384': "Prefer an Ed25519 host key, and remove the HostKey line for the ECDSA key.",
    'ecdsa-sha2-nistp521': "Prefer an Ed25519 host key, and remove the HostKey line for the ECDSA key.",
    'ssh-dss': "DSA host keys are limited to 1024 bits and were removed from OpenSSH entirely in 10.0. Remove the DSA HostKey line.",
    'diffie-hellman-group1-sha1': "Disabled by default since OpenSSH 7.0; if it is still offered, an explicit KexAlgorithms line has re-enabled it.",
    'diffie-hellman-group14-sha1': "Use diffie-hellman-group14-sha256 or, better, curve25519-sha256 instead.",
    'diffie-hellman-group-exchange-sha1': "Use diffie-hellman-group-exchange-sha256 (with /etc/ssh/moduli entries of 3072 bits or more) or curve25519-sha256 instead.",
    'diffie-hellman-group14-sha256': "Still widely used and not broken; remove it once all clients support curve25519-sha256 or group16/group18.",
    'chacha20-poly1305@openssh.com': "chacha20-poly1305 is itself a strong cipher; it is flagged only because of Terrapin. Upgrading the server (and clients) to OpenSSH 9.6+ with strict key exchange removes the problem without dropping the cipher.",
}

_TERRAPIN_RE = re.compile(r'terrapin|cve-2023-48795', re.I)


def explain(notes):
    """notes: list of ssh-audit fail/warn strings -> list of (label, text)."""
    out, seen = [], set()
    for n in notes:
        low = n.lower()
        for rx, label, text in NOTE_KB:
            if re.search(rx, low):
                if label not in seen:
                    out.append((label, text))
                    seen.add(label)
                break
    return out


def software_info(banner):
    """ssh-audit 'banner' dict -> (product, (major, minor) or None, display)."""
    sw = (banner or {}).get('software') or ''
    raw = (banner or {}).get('raw') or sw
    m = re.match(r'OpenSSH_(\d+)\.(\d+)', sw)
    if m:
        return 'openssh', (int(m.group(1)), int(m.group(2))), raw
    if sw.lower().startswith('dropbear'):
        return 'dropbear', None, raw
    return ('other' if sw else 'unknown'), None, raw or 'unknown SSH server'


def remediation(cat, algo, product, version, recommendation_verb='remove'):
    """Step-by-step remediation for removing (or changing) one algorithm."""
    c = CATEGORY[cat]
    d = c['directive']
    steps = []
    if product == 'openssh':
        if version is not None and version < (7, 5):
            steps.append("This OpenSSH release (older than 7.5) is out of support and cannot remove single algorithms from the default list. Upgrade OpenSSH (or the OS), then apply the change below.")
        steps.append("In /etc/ssh/sshd_config, or a drop-in file such as /etc/ssh/sshd_config.d/10-hardening.conf (read first on distributions that include sshd_config.d at the top of sshd_config - the first value sshd reads for a keyword wins), add:\n    %s -%s\n"
                     "The leading \"-\" removes the algorithm from OpenSSH's default list (OpenSSH 7.5+). If %s is already set explicitly, delete %s from that list instead. Preferred values, where this OpenSSH version supports them (check with: ssh -Q %s): %s."
                     % (d, algo, d, algo, c['query'], c['good']))
        steps.append("Check the configuration and the effective value: sshd -t && sshd -T | grep -i '^%s'" % d.lower())
        steps.append("Reload the SSH service so new connections use it (existing sessions are not dropped): systemctl reload sshd (\"ssh\" on Debian / Ubuntu).")
    elif product == 'dropbear':
        steps.append("Dropbear selects algorithms at build time (localoptions.h) or through the distribution / appliance package. Upgrade Dropbear to the current release, or rebuild / reconfigure it without %s." % algo)
    else:
        steps.append("Remove %s from the SSH server's allowed %s list in its configuration (see the vendor documentation for this server / appliance), or upgrade its firmware to a release that no longer offers it. Recommended alternatives: %s." % (algo, c['word'] + 's', c['good']))
    steps.append("Re-run the scan, or check with: ssh -vv -o %s=%s <host> (the connection should now be refused for that algorithm)."
                 % (d, algo) if product == 'openssh' else "Re-run the scan to confirm the algorithm is no longer offered.")
    steps.append("Compatibility: very old clients and libraries (legacy network gear, old Java / JSch, embedded devices) may only support the removed algorithm. Test representative clients first, e.g. ssh -vv <host> from them.")
    return '\n'.join('%d. %s' % (i, s) for i, s in enumerate(steps, 1))


def details(cat, algo, notes, ip, port, banner, recs, keysize=None):
    """Full details text for one ssh-audit algorithm finding."""
    product, version, display = software_info(banner)
    c = CATEGORY[cat]
    size = (' (%d-bit)' % keysize) if keysize else ''
    lines = ["The SSH server on %s:%s (%s) offers the %s %s%s, which ssh-audit flags as: %s."
             % (ip, port, display, c['word'], algo, size, '; '.join(notes))]
    for label, text in explain(notes):
        lines.append("%s: %s" % (label, text))
    if algo in ALGO_NOTES:
        lines.append(ALGO_NOTES[algo])
    if recs:
        lines.append("ssh-audit recommendation: %s." % '; '.join(recs))
    lines.append("Remediation:\n" + remediation(cat, algo, product, version))
    lines.append("References: https://www.ssh-audit.com/hardening_guides.html ; RFC 9142 (SSH key exchange recommendations) ; RFC 8332 (rsa-sha2 signatures).")
    return '\n\n'.join(lines)


def hardening_snippet(removals, product, version):
    """removals: {cat: [algo, ...]} -> one consolidated sshd_config snippet."""
    if product != 'openssh' or not removals:
        return None
    lines = ["# twigs: remove the algorithms flagged by ssh-audit (OpenSSH 7.5+ syntax)"]
    for cat in ('kex', 'key', 'enc', 'mac'):
        if removals.get(cat):
            lines.append('%s -%s' % (CATEGORY[cat]['directive'], ','.join(removals[cat])))
    return '\n'.join(lines)


def is_terrapin(notes):
    return any(_TERRAPIN_RE.search(n) for n in notes)
