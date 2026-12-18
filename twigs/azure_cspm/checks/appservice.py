"""App Service and Azure Functions checks."""
import datetime

from ..core import check, Finding, p, low, is_true, label, today, version_tuple

SITE = 'microsoft.web/sites'
BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/app-service-security-baseline'
API = '2023-12-01'
CONFIG = '/config/web?api-version=' + API

# Upstream end-of-life dates for language runtimes offered by App Service.
D = datetime.date
EOL = {
    'python': {(2, 7): D(2020, 1, 1), (3, 6): D(2021, 12, 23), (3, 7): D(2023, 6, 27), (3, 8): D(2024, 10, 7),
               (3, 9): D(2025, 10, 31), (3, 10): D(2026, 10, 31), (3, 11): D(2027, 10, 31), (3, 12): D(2028, 10, 31)},
    'node': {(10,): D(2021, 4, 30), (12,): D(2022, 4, 30), (14,): D(2023, 4, 30), (16,): D(2023, 9, 11),
             (18,): D(2025, 4, 30), (20,): D(2026, 4, 30), (22,): D(2027, 4, 30)},
    'php': {(5, 6): D(2018, 12, 31), (7, 2): D(2020, 11, 30), (7, 3): D(2021, 12, 6), (7, 4): D(2022, 11, 28),
            (8, 0): D(2023, 11, 26), (8, 1): D(2025, 12, 31), (8, 2): D(2026, 12, 31), (8, 3): D(2027, 12, 31)},
    'dotnetcore': {(2, 1): D(2021, 8, 21), (3, 1): D(2022, 12, 13), (5, 0): D(2022, 5, 10), (6, 0): D(2024, 11, 12),
                   (7, 0): D(2024, 5, 14), (8, 0): D(2026, 11, 10), (9, 0): D(2026, 11, 10), (10, 0): D(2028, 11, 14)},
}
EOL['dotnet'] = EOL['dotnetcore']


def runtime_eol(stack, version, when=None):
    """Return the EOL date if stack/version is past end of life, else None."""
    table = EOL.get(low(stack))
    vt = version_tuple(version)
    if not table or not vt:
        return None
    when = when or today()
    width = len(next(iter(table)))
    key = vt[:width]
    if key in table:
        return table[key] if table[key] < when else None
    oldest = min(table)
    if key < oldest:
        return table[oldest]
    return None


def _runtimes(site, cfg):
    """[(stack, version)] from linuxFxVersion and Windows stack settings."""
    out = []
    fx = p(cfg, 'linuxFxVersion') or p(site, 'siteConfig.linuxFxVersion')
    if fx and '|' in fx:
        stack, ver = fx.split('|', 1)
        out.append((low(stack), ver))
    for stack, prop in (('php', 'phpVersion'), ('python', 'pythonVersion'), ('node', 'nodeVersion')):
        v = p(cfg, prop)
        if v and low(v) not in ('off', ''):
            out.append((stack, v.lstrip('~')))
    nv = p(cfg, 'netFrameworkVersion')
    if nv and low(nv).startswith('v') and version_tuple(nv) >= (5,):
        out.append(('dotnet', nv[1:]))
    return out


def _sites(inv):
    return [s for s in inv.resources(SITE) if 'workflowapp' not in low(s.get('kind'))]


def _configs(inv):
    return inv.children(_sites(inv), CONFIG)


def _kind(s):
    return 'Function app' if 'functionapp' in low(s.get('kind')) else 'Web app'


@check(id='azure-cspm-appservice-001', service='App Service', rating=3,
       title='App Service app accepts plain HTTP',
       description='"HTTPS Only" is off, so the app serves requests over unencrypted HTTP.',
       rationale='Session cookies, credentials and data sent over HTTP can be intercepted or modified.',
       remediation='az webapp update -n <app> -g <rg> --https-only true',
       references=['https://learn.microsoft.com/azure/app-service/configure-ssl-bindings#enforce-https', BASELINE],
       mcsb=['DP-3'])
def https_only(inv):
    for s in _sites(inv):
        if not is_true(p(s, 'httpsOnly')):
            yield Finding(s['id'], "%s %s has httpsOnly=%s" % (_kind(s), label(s), p(s, 'httpsOnly')))


@check(id='azure-cspm-appservice-002', service='App Service', rating=3,
       title='App Service app allows TLS versions older than 1.2',
       description='The minimum inbound TLS version of the app or its SCM (Kudu) site is 1.0 or 1.1.',
       rationale='TLS 1.0 and 1.1 are deprecated and vulnerable.',
       remediation='az webapp config set -n <app> -g <rg> --min-tls-version 1.2 (and set the SCM minimum TLS version to 1.2).',
       references=['https://learn.microsoft.com/azure/app-service/overview-tls', BASELINE],
       mcsb=['DP-3'])
def min_tls(inv):
    for s, cfg in _configs(inv):
        bad = []
        for prop in ('minTlsVersion', 'scmMinTlsVersion'):
            v = p(cfg or {}, prop)
            if v in ('1.0', '1.1'):
                bad.append('%s=%s' % (prop, v))
        if bad:
            yield Finding(s['id'], "%s %s: %s" % (_kind(s), label(s), ', '.join(bad)))


@check(id='azure-cspm-appservice-003', service='App Service', rating=3,
       title='App Service app allows unencrypted FTP',
       description='FTP state is "All allowed", so deployment over plain FTP is possible.',
       rationale='FTP sends deployment credentials and code in clear text.',
       remediation='Set FTP state to "FTPS only" or "Disabled": az webapp config set -n <app> -g <rg> --ftps-state Disabled',
       references=['https://learn.microsoft.com/azure/app-service/deploy-ftp', BASELINE],
       mcsb=['DP-3'])
def ftp(inv):
    for s, cfg in _configs(inv):
        if low(p(cfg or {}, 'ftpsState')) == 'allallowed':
            yield Finding(s['id'], "%s %s has ftpsState=AllAllowed" % (_kind(s), label(s)))


@check(id='azure-cspm-appservice-004', service='App Service', rating=3,
       title='App Service remote debugging is enabled',
       description='Remote debugging is turned on for the app.',
       rationale='Remote debugging opens additional ports and lets debugger clients attach to the production process.',
       remediation='az webapp config set -n <app> -g <rg> --remote-debugging-enabled false',
       references=['https://learn.microsoft.com/azure/app-service/configure-common', BASELINE],
       mcsb=['PV-2'])
def remote_debugging(inv):
    for s, cfg in _configs(inv):
        if is_true(p(cfg or {}, 'remoteDebuggingEnabled')):
            yield Finding(s['id'], "%s %s has remote debugging enabled" % (_kind(s), label(s)))


@check(id='azure-cspm-appservice-005', service='App Service', rating=1,
       title='App Service app has no managed identity',
       description='The app has neither a system-assigned nor a user-assigned managed identity.',
       rationale='Without a managed identity, apps usually authenticate to other Azure services with secrets stored in configuration.',
       remediation='Enable a managed identity and use it (with Key Vault references) instead of stored credentials.',
       references=['https://learn.microsoft.com/azure/app-service/overview-managed-identity', BASELINE],
       mcsb=['IM-3'])
def managed_identity(inv):
    for s in _sites(inv):
        if low((s.get('identity') or {}).get('type')) in ('', 'none'):
            yield Finding(s['id'], "%s %s has no managed identity" % (_kind(s), label(s)))


@check(id='azure-cspm-appservice-006', service='App Service', rating=2,
       title='App Service basic authentication publishing is enabled',
       description='Basic (username/password) authentication is allowed for FTP or SCM (Kudu / Web Deploy) publishing.',
       rationale='Publishing credentials are long-lived shared secrets; Microsoft Entra based deployment ties publishing to identities and audit logs.',
       remediation='Disable basic authentication for FTP and SCM publishing in Configuration > General settings, and deploy using Entra ID credentials.',
       references=['https://learn.microsoft.com/azure/app-service/configure-basic-auth-disable', BASELINE],
       mcsb=['IM-1'])
def basic_auth(inv):
    sites = _sites(inv)
    flagged = {}
    for kind in ('scm', 'ftp'):
        for s, body in inv.children(sites, '/basicPublishingCredentialsPolicies/%s?api-version=%s' % (kind, API)):
            if is_true(p(body or {}, 'allow')):
                flagged.setdefault(s['id'], (s, []))[1].append(kind.upper())
    for sid, (s, kinds) in flagged.items():
        yield Finding(sid, "%s %s allows basic authentication for %s" % (_kind(s), label(s), ' and '.join(kinds)))


@check(id='azure-cspm-appservice-007', service='App Service', rating=3,
       title='App Service app runs an end-of-life language runtime',
       description='The configured language runtime version no longer receives security updates from its maintainers.',
       rationale='Vulnerabilities in end-of-life runtimes are not fixed, and App Service eventually stops supporting them.',
       remediation='Upgrade the app to a supported runtime version and update the stack setting.',
       references=['https://learn.microsoft.com/azure/app-service/language-support-policy', BASELINE],
       mcsb=['PV-6'])
def eol_runtime(inv):
    for s, cfg in _configs(inv):
        for stack, ver in _runtimes(s, cfg or {}):
            eol = runtime_eol(stack, ver)
            if eol:
                yield Finding(s['id'], "%s %s runs %s %s (end of life %s)" % (_kind(s), label(s), stack, ver, eol.isoformat()))


@check(id='azure-cspm-appservice-008', service='App Service', rating=2,
       title='App Service CORS allows all origins',
       description='The app CORS configuration allows any origin (*).',
       rationale='Any website can make cross-origin requests to the app from a user\'s browser.',
       remediation='Replace * with the specific origins that need access: az webapp cors remove/add ...',
       references=['https://learn.microsoft.com/azure/app-service/app-service-web-tutorial-rest-api', BASELINE],
       mcsb=['PV-2'])
def cors(inv):
    for s, cfg in _configs(inv):
        if '*' in (p(cfg or {}, 'cors.allowedOrigins') or []):
            yield Finding(s['id'], "%s %s allows CORS requests from any origin" % (_kind(s), label(s)))


AUTH = '/config/authsettingsV2?api-version=2022-03-01'


@check(id='azure-cspm-appservice-009', service='App Service', rating=1,
       title='App Service built-in authentication is not used',
       description='App Service authentication is turned off for the web app. The app may have its own sign-in, which cannot be seen from Azure. Function apps are not included.',
       rationale='Without authentication in front of the app, everything depends on the application code checking each request.',
       remediation='Check that the app has its own sign-in or is meant to be public, and accept the finding if so. Otherwise add Microsoft Entra ID as identity provider under Settings > Authentication.',
       references=['https://learn.microsoft.com/azure/app-service/overview-authentication-authorization', BASELINE],
       mcsb=['IM-1'])
def app_auth(inv):
    sites = [s for s in _sites(inv) if 'functionapp' not in low(s.get('kind'))]
    for s, body in inv.children(sites, AUTH):
        if not is_true(p(body or {}, 'platform.enabled')):
            yield Finding(s['id'], "Web app %s does not use App Service authentication" % label(s))


@check(id='azure-cspm-appservice-010', service='App Service', rating=4,
       title='App identity has a privileged role over the whole subscription',
       description='The managed identity of a web app or function app holds Owner, Contributor, User Access Administrator or Role Based Access Control Administrator on the subscription or a management group.',
       rationale='Anyone who can run code in the app, for example through a vulnerability, can use its identity to take over the subscription.',
       remediation='Replace the assignment with a role that only allows what the app needs, on the resources it uses.',
       references=['https://learn.microsoft.com/azure/app-service/overview-managed-identity',
                   'https://learn.microsoft.com/azure/role-based-access-control/best-practices'],
       mcsb=['PA-7'])
def app_identity_privileged(inv):
    from .cyclecloud import _broad_roles
    for s in _sites(inv):
        for ident, role, scope in _broad_roles(inv, s):
            yield Finding(s['id'], "%s %s: managed identity %s holds %s at scope %s" % (_kind(s), label(s), ident, role, scope))


def _open_to_all(site, cfg):
    if low(p(site, 'publicNetworkAccess') or p(cfg, 'publicNetworkAccess') or 'Enabled') == 'disabled':
        return False
    if p(site, 'hostingEnvironmentProfile.id'):
        return False     # App Service Environment: exposure depends on the environment's network
    if low(p(cfg, 'ipSecurityRestrictionsDefaultAction')) == 'deny':
        return False
    rules = p(cfg, 'ipSecurityRestrictions') or []
    everyone = ('any', '0.0.0.0/0')
    # adding any allow rule makes Azure deny everything else
    limited = [r for r in rules if low(r.get('action') or 'Allow') == 'allow' and low(r.get('ipAddress')) not in everyone]
    return not limited or any(low(r.get('action') or 'Allow') == 'allow' and low(r.get('ipAddress')) == '0.0.0.0/0' for r in rules)


@check(id='azure-cspm-appservice-011', service='App Service', rating=2,
       title='Function app is reachable from all networks',
       description='Public network access to the function app is enabled without access restrictions.',
       rationale='Functions are often internal back ends protected only by a key. Limiting the networks that can reach them reduces the effect of a leaked key or a vulnerable function.',
       remediation='Allow only the required networks or front end (Networking > Access restrictions), or disable public network access and use a private endpoint. Accept the finding for functions that serve the public.',
       references=['https://learn.microsoft.com/azure/azure-functions/functions-networking-options',
                   'https://learn.microsoft.com/azure/app-service/overview-access-restrictions'],
       mcsb=['NS-2'])
def function_public(inv):
    for s, cfg in _configs(inv):
        if 'functionapp' in low(s.get('kind')) and _open_to_all(s, cfg or {}):
            yield Finding(s['id'], "Function app %s accepts connections from all networks" % label(s))
