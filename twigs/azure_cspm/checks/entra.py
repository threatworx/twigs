"""Microsoft Entra ID tenant checks (Microsoft Graph).

Require Microsoft Graph application permissions Policy.Read.All and Directory.Read.All
for the scanning identity. Without them the checks are reported as not evaluated.
"""
from ..core import check, Finding, NotEvaluated, low, parse_time

GLOBAL_ADMIN = '62e90394-69f5-4237-9190-012177145e10'
ADMIN_ROLES = (GLOBAL_ADMIN,
               'e8611ab8-c189-46e8-94e1-60213ab1f814',  # Privileged Role Administrator
               '194ae4cb-b126-40b2-bd5b-6091b380977d',  # Security Administrator
               'fe930be7-5e62-47db-91af-98c3a49a38b1',  # User Administrator
               '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3',  # Application Administrator
               '158c047a-c907-4556-b7ef-446551a6b5f7',  # Cloud Application Administrator
               '29232cdf-9323-42fd-ade2-1d097af3e4de',  # Exchange Administrator
               'f28a1f50-f6e7-4571-818b-6a12f2af6b6c',  # SharePoint Administrator
               'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9',  # Conditional Access Administrator
               '729827e3-9c14-49f7-bb1b-9608f156bbb8')  # Helpdesk Administrator
MEMBER_GUEST_ROLE = 'a0b1b346-4d3e-4e8b-98f8-753987be4970'
LEGACY_CONSENT = 'managepermissiongrantsforself.microsoft-user-default-legacy'
MAX_GLOBAL_ADMINS = 4
MAX_SECRET_DAYS = 730
BASELINE = 'https://learn.microsoft.com/entra/fundamentals/configure-security'
CA_DOC = 'https://learn.microsoft.com/entra/identity/conditional-access/overview'


def _tenant(inv):
    return '/tenants/' + inv.tenant_id


def _security_defaults(inv):
    return (inv.graph('/v1.0/policies/identitySecurityDefaultsEnforcementPolicy') or {}).get('isEnabled') is True


def _ca_policies(inv):
    """Enabled Conditional Access policies ([] if the tenant has no Entra ID P1 licence)."""
    try:
        items = inv.graph_list('/v1.0/identity/conditionalAccess/policies')
    except NotEvaluated as e:
        msg = low(str(e))
        if 'premium' in msg or 'licen' in msg:
            return []
        raise
    return [x for x in items if low(x.get('state')) == 'enabled']


def _requires_mfa(pol):
    gc = pol.get('grantControls') or {}
    return 'mfa' in [low(c) for c in gc.get('builtInControls') or []] or bool(gc.get('authenticationStrength'))


def _all_apps(pol):
    apps = ((pol.get('conditions') or {}).get('applications') or {}).get('includeApplications') or []
    return 'all' in [low(a) for a in apps]


def _users(pol):
    return (pol.get('conditions') or {}).get('users') or {}


def _covers_all_users(pol):
    return 'all' in [low(u) for u in _users(pol).get('includeUsers') or []]


def _tenant_check(**meta):
    meta.setdefault('scope', 'tenant')
    meta.setdefault('service', 'Microsoft Entra ID')
    meta.setdefault('permissions', 'Microsoft Graph Policy.Read.All and Directory.Read.All (application)')
    return check(**meta)


@_tenant_check(id='azure-cspm-entra-001', rating=5,
               title='Multifactor authentication is not required for all users',
               description='Neither security defaults nor an enabled Conditional Access policy requires MFA for all users on all cloud apps.',
               rationale='Password-only accounts are compromised by phishing, password spraying and credential stuffing; MFA blocks the vast majority of these attacks.',
               remediation='Enable security defaults, or (with Entra ID P1) create a Conditional Access policy for All users / All cloud apps requiring multifactor authentication, excluding only emergency access accounts.',
               references=['https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-mfa-strength', CA_DOC],
               mcsb=['IM-6'])
def mfa_all_users(inv):
    if _security_defaults(inv):
        return
    if any(_covers_all_users(x) and _all_apps(x) and _requires_mfa(x) for x in _ca_policies(inv)):
        return
    yield Finding(_tenant(inv), "No security defaults and no enabled Conditional Access policy requiring MFA for all users", tenant_id=inv.tenant_id)


@_tenant_check(id='azure-cspm-entra-002', rating=5,
               title='Multifactor authentication is not required for administrators',
               description='Neither security defaults nor an enabled Conditional Access policy requires MFA for privileged directory roles.',
               rationale='Administrator accounts are the most valuable targets; a single compromised admin can take over the tenant and every Azure subscription.',
               remediation='Create a Conditional Access policy that requires phishing-resistant MFA for all privileged directory roles.',
               references=['https://learn.microsoft.com/entra/identity/conditional-access/policy-old-require-mfa-admin', CA_DOC],
               mcsb=['IM-6', 'PA-1'])
def mfa_admins(inv):
    if _security_defaults(inv):
        return
    covered = set()
    for pol in _ca_policies(inv):
        if not (_all_apps(pol) and _requires_mfa(pol)):
            continue
        if _covers_all_users(pol):
            return
        covered.update(low(r) for r in _users(pol).get('includeRoles') or [])
    missing = [r for r in ADMIN_ROLES if r not in covered]
    if missing:
        yield Finding(_tenant(inv), "MFA is not enforced for %d privileged role(s)%s"
                      % (len(missing), ' including Global Administrator' if GLOBAL_ADMIN in missing else ''), tenant_id=inv.tenant_id)


@_tenant_check(id='azure-cspm-entra-003', rating=4,
               title='Legacy authentication is not blocked',
               description='Neither security defaults nor an enabled Conditional Access policy blocks legacy authentication protocols for all users.',
               rationale='Legacy protocols (POP, IMAP, SMTP AUTH, older Office clients) cannot do MFA and are the main channel for password spraying.',
               remediation='Create a Conditional Access policy for All users, client apps "Exchange ActiveSync" and "Other clients", grant: Block.',
               references=['https://learn.microsoft.com/entra/identity/conditional-access/policy-block-legacy-authentication', CA_DOC],
               mcsb=['IM-6'])
def legacy_auth(inv):
    if _security_defaults(inv):
        return
    for pol in _ca_policies(inv):
        types = [low(t) for t in (pol.get('conditions') or {}).get('clientAppTypes') or []]
        block = 'block' in [low(c) for c in (pol.get('grantControls') or {}).get('builtInControls') or []]
        if _covers_all_users(pol) and block and 'exchangeactivesync' in types and 'other' in types:
            return
    yield Finding(_tenant(inv), "No security defaults and no Conditional Access policy blocking legacy authentication", tenant_id=inv.tenant_id)


def _global_admins(inv):
    path = "/v1.0/roleManagement/directory/roleAssignments?$filter=roleDefinitionId%20eq%20%27" + GLOBAL_ADMIN + "%27"
    return inv.graph_list(path)


@_tenant_check(id='azure-cspm-entra-004', rating=3,
               title='Too many Global Administrators',
               description='More than %d principals hold an active Global Administrator assignment.' % MAX_GLOBAL_ADMINS,
               rationale='Each Global Administrator can control the whole tenant and every subscription; fewer standing admins means a smaller attack surface.',
               remediation='Reduce standing Global Administrator assignments, use less privileged roles and make remaining assignments eligible through Privileged Identity Management.',
               references=['https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices'],
               mcsb=['PA-1'])
def too_many_global_admins(inv):
    n = len(_global_admins(inv))
    if n > MAX_GLOBAL_ADMINS:
        yield Finding(_tenant(inv) + '/roles/globalAdministrator', "%d active Global Administrator assignments" % n, tenant_id=inv.tenant_id)


@_tenant_check(id='azure-cspm-entra-005', rating=2,
               title='Fewer than two Global Administrators',
               description='Fewer than two principals hold an active Global Administrator assignment.',
               rationale='With a single Global Administrator the tenant can be locked out if that account is lost or blocked; keep at least two (e.g. emergency access accounts).',
               remediation='Create two cloud-only emergency access accounts with Global Administrator and strong, monitored credentials.',
               references=['https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access'],
               mcsb=['PA-5'])
def too_few_global_admins(inv):
    n = len(_global_admins(inv))
    if n < 2:
        yield Finding(_tenant(inv) + '/roles/globalAdministrator', "%d active Global Administrator assignment(s)" % n, tenant_id=inv.tenant_id)


def _authz(inv):
    return inv.graph('/v1.0/policies/authorizationPolicy') or {}


@_tenant_check(id='azure-cspm-entra-006', rating=2,
               title='Anyone in the organisation, including guests, can invite guests',
               description='The external collaboration setting allows all users, including guests, to invite guest users.',
               rationale='Unrestricted guest invitation lets external accounts be added to the directory without oversight.',
               remediation='Set guest invite restrictions to "Only users assigned to specific admin roles" or "Member users and users assigned to specific admin roles".',
               references=['https://learn.microsoft.com/entra/external-id/external-collaboration-settings-configure'],
               mcsb=['PA-4'])
def guest_invites(inv):
    v = _authz(inv).get('allowInvitesFrom')
    if low(v) == 'everyone':
        yield Finding(_tenant(inv) + '/policies/authorizationPolicy', "allowInvitesFrom=%s" % v, tenant_id=inv.tenant_id)


@_tenant_check(id='azure-cspm-entra-007', rating=3,
               title='Guest users have the same directory access as members',
               description='Guest user access is set to "same access as members".',
               rationale='Guests can then enumerate all users, groups and applications in the directory, which helps attackers who compromise a partner account.',
               remediation='Set guest user access to "limited access" (default) or "restricted access".',
               references=['https://learn.microsoft.com/entra/identity/users/users-restrict-guest-permissions'],
               mcsb=['PA-7'])
def guest_access(inv):
    if low(_authz(inv).get('guestUserRoleId')) == MEMBER_GUEST_ROLE:
        yield Finding(_tenant(inv) + '/policies/authorizationPolicy', "Guests have member-level directory access", tenant_id=inv.tenant_id)


@_tenant_check(id='azure-cspm-entra-008', rating=2,
               title='Users can register applications',
               description='All users are allowed to create application registrations.',
               rationale='User-created applications can be granted permissions and credentials outside of IT governance and used for persistence.',
               remediation='Set "Users can register applications" to No and grant the Application Developer role to those who need it.',
               references=['https://learn.microsoft.com/entra/identity/role-based-access-control/delegate-app-roles'],
               mcsb=['PA-7'])
def app_registration(inv):
    if (_authz(inv).get('defaultUserRolePermissions') or {}).get('allowedToCreateApps') is True:
        yield Finding(_tenant(inv) + '/policies/authorizationPolicy', "Users can register applications", tenant_id=inv.tenant_id)


@_tenant_check(id='azure-cspm-entra-009', rating=3,
               title='Users can consent to any application',
               description='User consent settings allow users to grant any application access to their data.',
               rationale='Consent phishing tricks users into granting malicious apps persistent access to mail and files without any password being stolen.',
               remediation='Allow user consent only for apps from verified publishers for low-impact permissions (or disable it) and set up the admin consent workflow.',
               references=['https://learn.microsoft.com/entra/identity/enterprise-apps/configure-user-consent'],
               mcsb=['IM-3'])
def user_consent(inv):
    pols = [low(x) for x in (_authz(inv).get('defaultUserRolePermissions') or {}).get('permissionGrantPoliciesAssigned') or []]
    if LEGACY_CONSENT in pols:
        yield Finding(_tenant(inv) + '/policies/authorizationPolicy', "Users can consent to any application", tenant_id=inv.tenant_id)


@_tenant_check(id='azure-cspm-entra-010', rating=1,
               title='Users can create Microsoft Entra tenants',
               description='Non-admin users are allowed to create new Microsoft Entra tenants.',
               rationale='Users become Global Administrator of tenants they create, outside your governance, which can be used for shadow IT or data exfiltration.',
               remediation='Set "Restrict non-admin users from creating tenants" to Yes.',
               references=['https://learn.microsoft.com/entra/fundamentals/users-default-permissions'],
               mcsb=['PA-7'])
def tenant_creation(inv):
    if (_authz(inv).get('defaultUserRolePermissions') or {}).get('allowedToCreateTenants') is True:
        yield Finding(_tenant(inv) + '/policies/authorizationPolicy', "Users can create tenants", tenant_id=inv.tenant_id)


@_tenant_check(id='azure-cspm-entra-011', rating=2,
               title='Application client secret valid for more than two years',
               description='An application registration has a client secret whose lifetime exceeds %d days.' % MAX_SECRET_DAYS,
               rationale='Long-lived secrets are rarely rotated and stay valid long after they may have leaked. Certificates or workload identity federation are preferred.',
               remediation='Replace the secret with a certificate or federated credential, or with a secret of at most 12 months, and remove the long-lived secret.',
               references=['https://learn.microsoft.com/entra/identity-platform/security-best-practices-for-app-registration'],
               mcsb=['IM-8'])
def long_secrets(inv):
    apps = inv.graph_list('/v1.0/applications?$select=id,appId,displayName,passwordCredentials')
    for app in apps:
        bad = []
        for cred in app.get('passwordCredentials') or []:
            start, end = parse_time(cred.get('startDateTime')), parse_time(cred.get('endDateTime'))
            if start and end and (end - start).days > MAX_SECRET_DAYS:
                bad.append("%s (expires %s)" % (cred.get('displayName') or cred.get('keyId'), end.strftime('%Y-%m-%d')))
        if bad:
            yield Finding('%s/applications/%s' % (_tenant(inv), app.get('appId')),
                          "Application %s (%s): %s" % (app.get('displayName'), app.get('appId'), ', '.join(bad)), tenant_id=inv.tenant_id)
