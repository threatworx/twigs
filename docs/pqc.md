# Post-quantum cryptography (PQC) checks

twigs reports how ready an asset is for post-quantum cryptography, in two
places:

| Where | Command | Code |
|---|---|---|
| External attack surface | `twigs easm` | `twigs/easm/pqc.py` |
| Host discovery | `twigs linux` (local or `--host_list`), and the SSH part in `twigs nmap` | `twigs/pqc_host.py`, `twigs/ssh_audit_json.py` |

Windows checks (PowerShell / `twigs windows`) are planned but not built yet.

## What is checked, and why

The urgent quantum risk is **"harvest now, decrypt later"**: encrypted traffic
recorded today can be decrypted once a large enough quantum computer exists,
unless its key exchange was post-quantum. The fix deployed today is **hybrid
key exchange**: classical X25519 / ECDH combined with ML-KEM (FIPS 203), in
TLS 1.3 and SSH. It is on by default in OpenSSL 3.5+, OpenSSH 10.0+, Go 1.24+,
current browsers and the major CDNs.

Signatures and certificates (RSA / ECDSA, to be replaced by ML-DSA, FIPS 204)
only need to be quantum-safe before an attacker could forge them, so twigs
only flags certificates that stay valid beyond NIST IR 8547's dates.

## Ratings

Missing post-quantum protection is not exploitable today, so:

| Result | Rating |
|---|---|
| Handshake **breaks** for post-quantum clients (`pqc-tls-large-hello`) | **Medium** (3) |
| Post-quantum protection missing, or only an obsolete draft | **Low** (2) |
| Post-quantum protection present; per-domain readiness summary | **Info** (1) |

All findings use the issue type **`Post-Quantum Cryptography`**.

## Check list

`<port>` in an ID is the port number. EASM IDs start with `easm-`; host IDs
have no prefix (e.g. `easm-pqc-tls-no-hybrid-443` from EASM,
`pqc-tls-no-hybrid-443` from host discovery).

### TLS key exchange (per TLS port)

| ID | Rating | Raised when |
|---|---|---|
| `pqc-tls-hybrid-<port>` | Info | The server supports a hybrid ML-KEM group. The finding names the groups and says whether the server **prefers** one (asks an X25519-only client to retry with it) |
| `pqc-tls-no-hybrid-<port>` | Low | TLS 1.3 works but no hybrid ML-KEM group is supported. Names the classical group negotiated |
| `pqc-tls-draft-kyber-<port>` | Low | Only the obsolete pre-standard `X25519Kyber768Draft00` group is supported |
| `pqc-tls-no-tls13-<port>` | Low | The server only does TLS 1.2, where hybrid key exchange is not defined |
| `pqc-tls-large-hello-<port>` | Medium | The server answers a normal TLS ClientHello but twice fails (timeout / reset) on the ~1.5 KB ClientHello that post-quantum browsers send. See [Large ClientHello test](#large-clienthello-test) |

These checks run on direct TLS ports and, in EASM, on protocols that switch
to TLS after a plain-text start. The finding text names the protocol, e.g.
"The SMTP STARTTLS service on [mail.example.com:25]...". See
[STARTTLS and protocol-wrapped TLS](#starttls-and-protocol-wrapped-tls).

Groups tested (IANA TLS Supported Groups):

| Group | Codepoint | Status |
|---|---|---|
| `X25519MLKEM768` | `0x11EC` | standard hybrid, what browsers send |
| `SecP256r1MLKEM768` | `0x11EB` | standard hybrid |
| `SecP384r1MLKEM1024` | `0x11ED` | standard hybrid |
| `X25519Kyber768Draft00` | `0x6399` | obsolete draft, reported separately |

### Certificates (per TLS port)

| ID | Rating | Raised when |
|---|---|---|
| `pqc-cert-long-lived-<port>` | Low | An RSA / ECDSA certificate is valid **after 2030** with a 112-bit-security key (RSA < 3072 bits), when NIST IR 8547 deprecates such keys; or any RSA / ECDSA certificate is valid **after 2035**, when NIST IR 8547 disallows RSA and elliptic-curve signatures |
| `pqc-cert-mldsa-<port>` | Info | The certificate key is ML-DSA-44 / 65 / 87 |

Certificates that expire before those dates raise nothing. Expired
certificates are left to the existing SSL checks.

### SSH key exchange (per SSH port)

| ID | Rating | Raised when |
|---|---|---|
| `pqc-ssh-hybrid-<port>` | Info | The server offers `mlkem768x25519-sha256`, `sntrup761x25519-sha512` (or its `@openssh.com` name), `mlkem768nistp256-sha256` or `mlkem1024nistp384-sha384` |
| `pqc-ssh-no-pq-kex-<port>` | Low | Only classical key exchange is offered. Mentions the obsolete `sntrup4591761x25519-sha512@tinyssh.org` if that is offered |

### Per-domain readiness summary (EASM only)

| ID | Rating | Raised when |
|---|---|---|
| `pqc-readiness-<domain>` | Info | Once per assessed root domain with at least one TLS or SSH result. Attached to the domain's root / primary asset |

The title gives the headline, e.g. *"Post-quantum readiness: 12 of 30 TLS and
0 of 2 SSH endpoints protected [example.com]"*. The details give:

- TLS endpoints with hybrid ML-KEM, as a count and percentage, split into
  **behind a CDN / WAF / load-balancer edge** (CDN provider such as
  Cloudflare / Akamai / Fastly, an edge service such as CloudFront or Front
  Door in `CLOUD_SERVICE:`, or a detected WAF) and **origin servers**
  (self-hosted or a cloud VM, e.g. `CLOUD_SERVICE:Compute`)
- SSH servers with post-quantum key exchange
- the number of endpoints that **break** with a post-quantum ClientHello, listed
  first as "fix first"
- the number of long-lived quantum-vulnerable certificates
- every endpoint without post-quantum key exchange and why (up to 50)

It is built from the per-endpoint findings of all assets that carry the
domain's `EASM_ROOT_DOMAIN:` tag, after all hosts are assessed and before
KEV / EPSS enrichment. Assets without a root-domain tag (e.g. an IP-only
seed) are summarised together under the first such asset.

### Host libraries (host discovery only)

| ID | Rating | Raised when |
|---|---|---|
| `pqc-host-openssl-mlkem` | Info | `openssl list -kem-algorithms` lists ML-KEM (OpenSSL 3.5+ or an ML-KEM provider) |
| `pqc-host-openssl-no-mlkem` | Low | The system `openssl` lists no ML-KEM |
| `pqc-host-ssh-client-pq` | Info | `ssh -Q kex` lists a post-quantum key exchange |
| `pqc-host-ssh-client-no-pq` | Low | The OpenSSH client has none (affects outbound SSH / SCP / git over SSH) |
| `pqc-host-gnutls-mlkem` | Info | `gnutls-cli --list` shows an ML-KEM group |
| `pqc-host-gnutls-no-mlkem` | Low | GnuTLS shows none |

These test what the library actually offers rather than comparing version
numbers, so vendor backports and add-on providers count. A library that is
not installed produces no finding.

## Where each check runs

| Check | `twigs easm` | `twigs easm --quick` | `twigs linux` | `twigs nmap` |
|---|---|---|---|---|
| TLS key exchange + certificates + large ClientHello | TLS and STARTTLS ports of every assessed host | TLS and STARTTLS ports found by the quick connect scan | every port the host listens on (direct TLS only) | – |
| SSH key exchange | ports nmap identifies as SSH | – (no nmap) | port 22, via ssh audit | port 22, via ssh audit |
| Host libraries | – | – | yes | – |
| Readiness summary | per root domain | per root domain | – | – |

### EASM

- **TLS ports:** open ports that are well-known TLS ports (443, 8443, 993,
  995, 465, 636, 989, 990, 3269, 5986) or that nmap identifies as TLS
  services; 443 when there is no port data.
- **STARTTLS ports:** open ports in the table below, by port number or by
  the service nmap identifies (so SMTP on a non-standard port is covered).
- **SSH:** nmap's `ssh2-enum-algos` script (categories safe, discovery),
  added to the EASM nmap scan.
- **CDN / load balancer:** when the IP belongs to a cloud or CDN provider
  (`CLOUD:` asset tag), the finding notes that the result may describe a
  CDN / load-balancer edge, which is where TLS settings must change. The
  note is left out for plain cloud VMs (`CLOUD_SERVICE:Compute`, `EC2`),
  where the server itself is the place to fix it.
- **Tags:** `PQC_KEX:<group or algorithm>` for every post-quantum group or
  SSH algorithm found, e.g. `PQC_KEX:X25519MLKEM768`.
- Runs after the SSL checks, also in `--quick` mode. Disable with
  `--no_pqc_check`.

### Host discovery (`twigs linux`)

- **TLS services:** listening TCP ports from `ss -tln` (or `netstat -tln`),
  probed from the machine running twigs, up to 64 per host. Port 22 is
  skipped (SSH is covered by the ssh audit). Ports bound only to loopback are
  probed only when scanning the local machine, and their findings say
  "loopback only". Non-TLS ports simply produce nothing.
- **SSH server:** reported by the ssh audit, which needs the
  **`ssh-audit` package, version 3.3.0 or later** (a twigs dependency). If it
  is missing, twigs logs an error and runs no SSH checks. Disable with
  `--no_ssh_audit`.
- **Tag:** `PQC Check` on hosts with PQC findings.
- Disable the library and TLS service checks with `--no_pqc_check`.

## How the TLS probe works

twigs' own TLS library (OpenSSL 1.1 / 3.0 on current scanner images) cannot do
ML-KEM, so `twigs/easm/pqc.py` builds TLS 1.3 ClientHello messages by hand and
reads only the server's first reply. No key exchange is completed and no
post-quantum maths is needed on the scanner. Per TLS port:

1. **Baseline:** offer x25519, secp256r1, secp384r1 and the three hybrid
   groups, with a key share for x25519 only.
   - TLS 1.2 ServerHello → `pqc-tls-no-tls13`, stop.
   - HelloRetryRequest naming a hybrid group → the server **prefers** it.
   - No answer / alert → not a usable TLS service, no finding.
2. **One probe per hybrid group (and the draft group):** offer only that
   group, with an empty key share. A server that supports it must answer
   with a HelloRetryRequest naming it; otherwise it sends an alert.

3. **Large ClientHello** (see below), 1–3 handshakes.

That is 3–8 short handshakes per port, which look like ordinary client
connections (no exploit payloads). A separate normal TLS connection fetches
the certificate. For STARTTLS services every connection first runs the
protocol's upgrade step.

### Large ClientHello test

Post-quantum clients (current Chrome, Edge, Firefox) send an X25519MLKEM768
key share of 1,216 bytes, which makes the ClientHello about 1.5 KB, more than
one TCP segment. Some firewalls, IPS / TLS-inspection devices, load balancers
and old TLS terminators expect the whole ClientHello in one packet and drop or
reset such connections, so those clients cannot connect at all (see
[tldr.fail](https://tldr.fail)).

twigs sends exactly that ClientHello. The ML-KEM-768 public key in it
(`MLKEM768_EK` in `pqc.py`) is a real key generated once with OpenSSL 3.5;
its private key was discarded, as twigs never completes the key exchange.

| Server reaction | Result |
|---|---|
| ServerHello choosing X25519MLKEM768 | hybrid supported (also confirms the server really accepts an ML-KEM key share) |
| Any other ServerHello, or a TLS alert | fine: the server read the message |
| Timeout / reset **twice**, while a normal-size ClientHello still works right afterwards | `pqc-tls-large-hello-<port>` (Medium) |
| Normal-size ClientHello also fails | no result (host or network problem, not size) |

The retry and the follow-up control handshake keep a single dropped packet or
a briefly unreachable host from raising the finding. Rate limiting or an IPS
that blocks the scanner after several connections can still cause a false
positive; the finding says how to confirm it with `openssl s_client`.

## STARTTLS and protocol-wrapped TLS

For these protocols twigs runs the plain-text upgrade, then the same TLS
probe and certificate fetch on the same connection:

| Protocol | Ports (or nmap service) | Upgrade | Label in findings |
|---|---|---|---|
| SMTP | 25, 587, 2525 (`smtp`, `submission`) | greeting, `EHLO twigs-easm.invalid`, `STARTTLS` only if advertised | SMTP STARTTLS |
| IMAP | 143 (`imap`) | `a1 STARTTLS` | IMAP STARTTLS |
| POP3 | 110 (`pop3`) | `STLS` | POP3 STLS |
| FTP | 21 (`ftp`) | `AUTH TLS` | FTP AUTH TLS |
| LDAP | 389 (`ldap`) | LDAPv3 StartTLS extended operation | LDAP StartTLS |
| RDP | 3389 (`ms-wbt-server`) | X.224 Connection Request asking for TLS / CredSSP | RDP |
| PostgreSQL | 5432 (`postgresql`) | SSLRequest | PostgreSQL |

- No credentials are sent and no mail is sent: the SMTP exchange stops at
  `STARTTLS`. The connection is closed after the server's first TLS reply.
- If the server refuses the upgrade (no `STARTTLS` in the EHLO reply, FTP
  `530`, LDAP error, RDP standard security only, PostgreSQL `N`), the port
  produces no finding.
- STARTTLS connections use a 15-second timeout, because SMTP servers often
  delay their greeting.
- **RDP** is the most likely source of real findings: Windows SChannel added
  the hybrid groups only recently (Windows Server 2025 / Windows 11), and they
  are off by default.

The probe was checked against an OpenSSL 3.5 client on public servers:
Cloudflare and Google (hybrid supported and preferred), Microsoft and Amazon
(supported, not preferred), GitHub (TLS 1.3 without hybrid) and TLS 1.2-only
servers. The two agreed every time. STARTTLS was checked the same way on
public mail servers: Gmail SMTP submission (hybrid, preferred), Office 365
SMTP and IMAP (TLS 1.3 without hybrid) and GMX POP3 (TLS 1.3 without
hybrid). Cloudflare, Google and Microsoft completed the large ClientHello with
X25519MLKEM768. The LDAP, RDP and PostgreSQL upgrades are covered by unit
tests against recorded protocol messages, not yet against live servers.

## Tests

```bash
python3 -m unittest tests.test_easm_pqc tests.test_pqc_host
```

## Known limitations

- `twigs linux` does not run the STARTTLS upgrades (direct TLS ports only).
- STARTTLS is not tried for XMPP (5222), Microsoft SQL Server (1433),
  MySQL (3306) or NNTP; QUIC / HTTP/3 (UDP) is not tested.
- EASM tests the ports of discovered hosts; a domain's MX hosts are tested
  only when they are themselves assessed as assets.
- SSH in `twigs easm --quick` is not tested (no nmap).
- `twigs linux` checks SSH on port 22 only.
- `twigs nmap` runs only the SSH check, not the TLS service or library checks.
- Windows hosts are not covered yet.
- NIST IR 8547's 2030 / 2035 dates come from its draft; check the final
  version before relying on the certificate finding text.
