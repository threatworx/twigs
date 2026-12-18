"""Microsoft Entra ID tenant checks (Microsoft Graph).

Require Microsoft Graph application permissions Policy.Read.All and Directory.Read.All
for the scanning identity. Without them the checks are reported as not evaluated.
"""
import datetime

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
EXPIRY_WARN_DAYS = 30
INACTIVE_DAYS = 90
APPLICATIONS = '/v1.0/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials'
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
               title='Guest invitations are not limited to administrators',
               description='The external collaboration setting allows all members, or everyone including guests, to invite guest users.',
               rationale='Unrestricted guest invitation lets external accounts be added to the directory without oversight.',
               remediation='Set guest invite restrictions to "Only users assigned to specific admin roles" or "Member users and users assigned to specific admin roles".',
               references=['https://learn.microsoft.com/entra/external-id/external-collaboration-settings-configure'],
               mcsb=['PA-4'])
def guest_invites(inv):
    v = _authz(inv).get('allowInvitesFrom')
    if low(v) in ('everyone', 'adminsguestinvitersandallmembers'):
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
    for app in inv.graph_list(APPLICATIONS):
        bad = []
        for cred in app.get('passwordCredentials') or []:
            start, end = parse_time(cred.get('startDateTime')), parse_time(cred.get('endDateTime'))
            if start and end and (end - start).days > MAX_SECRET_DAYS:
                bad.append("%s (expires %s)" % (cred.get('displayName') or cred.get('keyId'), end.strftime('%Y-%m-%d')))
        if bad:
            yield Finding('%s/applications/%s' % (_tenant(inv), app.get('appId')),
                          "Application %s (%s): %s" % (app.get('displayName'), app.get('appId'), ', '.join(bad)), tenant_id=inv.tenant_id)


@_tenant_check(id='azure-cspm-entra-012', rating=1,
               title='Application credentials are expired or about to expire',
               description='An application registration has client secrets or certificates that are past their expiry date or expire within %d days.' % EXPIRY_WARN_DAYS,
               rationale='Expired credentials no longer work, but they hide which ones are really in use and often point to an abandoned application that should be removed.',
               remediation='Delete the expired credentials. If the application has no valid credential and is not used, delete the registration.',
               references=['https://learn.microsoft.com/entra/identity-platform/security-best-practices-for-app-registration'],
               mcsb=['IM-3'])
def expired_credentials(inv):
    now = datetime.datetime.utcnow()
    for app in inv.graph_list(APPLICATIONS):
        creds = [('secret', c) for c in app.get('passwordCredentials') or []] + [('certificate', c) for c in app.get('keyCredentials') or []]
        expired = [(kind, parse_time(c.get('endDateTime'))) for kind, c in creds if parse_time(c.get('endDateTime'))]
        expired = [(kind, end) for kind, end in expired if end < now + datetime.timedelta(days=EXPIRY_WARN_DAYS)]
        if expired:
            yield Finding('%s/applications/%s' % (_tenant(inv), app.get('appId')), "Application %s (%s): %s%s"
                          % (app.get('displayName'), app.get('appId'), ', '.join('%s %s %s' % (k, 'expired' if e < now else 'expires', e.strftime('%Y-%m-%d')) for k, e in expired),
                             '; no other valid credential' if len(expired) == len(creds) else ''), tenant_id=inv.tenant_id)


GRAPH_SP = "/v1.0/servicePrincipals?$filter=appId%20eq%20%2700000003-0000-0000-c000-000000000000%27&$select=id,appRoles"
GRAPH_GRANTS = '/v1.0/servicePrincipals/%s/appRoleAssignedTo?$top=999'
# application permissions that allow taking over the tenant, or reading everyone's mail and files
POWERFUL = ('rolemanagement.readwrite.directory', 'approleassignment.readwrite.all', 'application.readwrite.all',
            'directory.readwrite.all', 'group.readwrite.all', 'user.readwrite.all', 'userauthenticationmethod.readwrite.all',
            'policy.readwrite.conditionalaccess', 'policy.readwrite.permissiongrant', 'domain.readwrite.all',
            'roleassignmentschedule.readwrite.directory', 'roleeligibilityschedule.readwrite.directory',
            'mail.read', 'mail.readwrite', 'mail.send', 'files.read.all', 'files.readwrite.all',
            'sites.read.all', 'sites.readwrite.all', 'sites.fullcontrol.all')


@_tenant_check(id='azure-cspm-entra-013', rating=3,
               title='Application holds powerful Microsoft Graph permissions',
               description='An application has been granted Microsoft Graph application permissions that could be used to take over the tenant, or to read or send mail and files for every user.',
               rationale='These permissions work without a signed-in user and without multifactor authentication. Anyone who gets hold of the application credential has the same power.',
               remediation='Remove permissions the application does not use, replace broad ones with narrower ones (for example Application.ReadWrite.OwnedBy, or mailbox and site scoping) and protect its credentials. Accept the finding for applications that need them.',
               references=['https://learn.microsoft.com/graph/permissions-reference', 'https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions'],
               mcsb=['PA-7', 'IM-3'])
def powerful_apps(inv):
    sps = inv.graph_list(GRAPH_SP)
    if not sps:
        raise NotEvaluated('the Microsoft Graph service principal is not visible')
    names = dict((low(r.get('id')), r.get('value')) for r in sps[0].get('appRoles') or [] if low(r.get('value')) in POWERFUL)
    by_app = {}
    for a in inv.graph_list(GRAPH_GRANTS % sps[0].get('id')):
        perm = names.get(low(a.get('appRoleId')))
        if perm:
            by_app.setdefault((a.get('principalId'), a.get('principalDisplayName')), set()).add(perm)
    for (pid, name), perms in sorted(by_app.items(), key=lambda x: str(x[0])):
        yield Finding('%s/servicePrincipals/%s' % (_tenant(inv), pid), "%s (%s): %s" % (name, pid, ', '.join(sorted(perms))), tenant_id=inv.tenant_id)


ROLE_SCHEDULES = '/v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal,roleDefinition'
EMERGENCY_ACCOUNTS = 2


@_tenant_check(id='azure-cspm-entra-014', rating=2,
               title='Privileged directory role is assigned permanently',
               description='Users or groups hold a privileged Microsoft Entra role permanently instead of activating it when needed through Privileged Identity Management. Up to %d permanent Global Administrators are allowed as emergency access accounts.' % EMERGENCY_ACCOUNTS,
               rationale='A permanent administrator is an administrator for whoever steals the account. Just-in-time activation limits the time, can require approval and leaves a record.',
               remediation='In Privileged Identity Management, change the assignments from active to eligible, with multifactor authentication and a justification on activation.',
               references=['https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-configure'],
               mcsb=['PA-2'],
               permissions='Microsoft Graph RoleManagement.Read.Directory (application); Microsoft Entra ID P2')
def permanent_admins(inv):
    by_role = {}
    for a in inv.graph_list(ROLE_SCHEDULES):
        role = low(a.get('roleDefinitionId'))
        if role not in ADMIN_ROLES or low(a.get('assignmentType')) != 'assigned' or a.get('endDateTime'):
            continue
        principal = a.get('principal') or {}
        if low(principal.get('@odata.type')).endswith('serviceprincipal'):
            continue   # applications cannot activate roles
        name = principal.get('userPrincipalName') or principal.get('displayName') or a.get('principalId')
        by_role.setdefault(role, ((a.get('roleDefinition') or {}).get('displayName') or role, set()))[1].add(str(name))
    for role, (name, who) in sorted(by_role.items()):
        if role == GLOBAL_ADMIN and len(who) <= EMERGENCY_ACCOUNTS:
            continue
        yield Finding('%s/roles/%s' % (_tenant(inv), role), "%s: %d permanent assignment(s): %s"
                      % (name, len(who), ', '.join(sorted(who)[:20])), tenant_id=inv.tenant_id)


@_tenant_check(id='azure-cspm-entra-015', rating=2,
               title='Weak sign-in methods are allowed',
               description='The authentication methods policy allows text messages or voice calls for sign-in verification, or enables no strong method (passkey, Microsoft Authenticator, Windows Hello or certificate).',
               rationale='Text messages and calls can be intercepted or redirected to another phone, and users can be tricked into giving the code away.',
               remediation='Enable passkeys (FIDO2) and Microsoft Authenticator, move users to them, then turn off the SMS and voice call methods under Protection > Authentication methods.',
               references=['https://learn.microsoft.com/entra/identity/authentication/concept-authentication-methods-manage', BASELINE],
               mcsb=['IM-6'])
def weak_methods(inv):
    pol = inv.graph('/v1.0/policies/authenticationMethodsPolicy') or {}
    on = set(low(m.get('id')) for m in pol.get('authenticationMethodConfigurations') or [] if low(m.get('state')) == 'enabled')
    problems = ['%s allowed' % name for mid, name in (('sms', 'text messages'), ('voice', 'voice calls')) if mid in on]
    if not on & set(('fido2', 'microsoftauthenticator', 'x509certificate')):
        problems.append('no strong method enabled')
    if problems:
        yield Finding(_tenant(inv) + '/policies/authenticationMethodsPolicy', '; '.join(problems), tenant_id=inv.tenant_id)


USERS = '/v1.0/users?$select=userPrincipalName,accountEnabled,createdDateTime,signInActivity&$top=500'
REGISTRATIONS = '/v1.0/reports/authenticationMethods/userRegistrationDetails'
AUDIT_PERMISSION = 'Microsoft Graph AuditLog.Read.All and Directory.Read.All (application); Microsoft Entra ID P1'


@_tenant_check(id='azure-cspm-entra-016', rating=2,
               title='Inactive user accounts are still enabled',
               description='Enabled user accounts have not signed in for %d days or more, or were created that long ago and never used.' % INACTIVE_DAYS,
               rationale='Nobody notices when a forgotten account is misused, and it often still has the access of its former owner.',
               remediation='Disable the accounts, then delete them after a waiting period. Use access reviews or lifecycle workflows to do this regularly. Keep emergency access accounts, and test them.',
               references=['https://learn.microsoft.com/entra/identity/monitoring-health/howto-manage-inactive-user-accounts', BASELINE],
               mcsb=['PA-3', 'PA-4'], permissions=AUDIT_PERMISSION)
def inactive_users(inv):
    limit = datetime.datetime.utcnow() - datetime.timedelta(days=INACTIVE_DAYS)
    names = []
    for u in inv.graph_list(USERS):
        created = parse_time(u.get('createdDateTime'))
        if u.get('accountEnabled') is not True or created is None or created > limit:
            continue
        seen = [parse_time(v) for k, v in (u.get('signInActivity') or {}).items() if k.endswith('DateTime') and v]
        if not seen or max(seen) < limit:
            names.append('%s (%s)' % (u.get('userPrincipalName'), 'last %s' % max(seen).date() if seen else 'never'))
    if names:
        yield Finding(_tenant(inv) + '/users/inactive', "%d inactive account(s): %s%s"
                      % (len(names), ', '.join(sorted(names)[:25]), ' ...' if len(names) > 25 else ''), tenant_id=inv.tenant_id)


def _without_mfa(inv, admins):
    names = sorted(str(u.get('userPrincipalName')) for u in inv.graph_list(REGISTRATIONS)
                   if u.get('isMfaCapable') is False and bool(u.get('isAdmin')) == admins and low(u.get('userType')) != 'guest')
    if names:
        yield Finding('%s/users/%s-without-mfa' % (_tenant(inv), 'admins' if admins else 'members'), "%d %s(s): %s%s"
                      % (len(names), 'administrator' if admins else 'user', ', '.join(names[:25]), ' ...' if len(names) > 25 else ''),
                      tenant_id=inv.tenant_id)


@_tenant_check(id='azure-cspm-entra-017', rating=4,
               title='Administrator has not set up multifactor authentication',
               description='A user with an administrator role has no registered method that can be used for multifactor authentication.',
               rationale='Even if a policy requires MFA, whoever signs in first with a stolen password can register their own method and take over the administrator account.',
               remediation='Have the administrators register a passkey or Microsoft Authenticator now, and protect registration of security information with Conditional Access.',
               references=['https://learn.microsoft.com/entra/identity/authentication/howto-authentication-methods-activity', CA_DOC],
               mcsb=['IM-6', 'PA-1'], permissions=AUDIT_PERMISSION)
def admins_without_mfa(inv):
    return _without_mfa(inv, True)


@_tenant_check(id='azure-cspm-entra-018', rating=3,
               title='Users have not set up multifactor authentication',
               description='Users without an administrator role have no registered method that can be used for multifactor authentication. Guests are not included.',
               rationale='These accounts are protected by a password only, or the first person who signs in with the password can register their own method.',
               remediation='Ask the users to register, for example with a registration campaign, and protect registration of security information with Conditional Access.',
               references=['https://learn.microsoft.com/entra/identity/authentication/howto-mfa-registration-campaign', CA_DOC],
               mcsb=['IM-6'], permissions=AUDIT_PERMISSION)
def users_without_mfa(inv):
    return _without_mfa(inv, False)


DEFAULT_GUEST_ROLE = '10dae51f-b6af-4016-8d66-8c2a99b929b3'


@_tenant_check(id='azure-cspm-entra-019', rating=1,
               title='Guest users can look up other users and groups',
               description='Guest user access is at the default level, which lets guests see the members of groups they can find and look up other users.',
               rationale='A compromised guest account can be used to collect names and group memberships for targeted attacks.',
               remediation='Set guest user access to the most restrictive level, "restricted to properties and memberships of their own directory objects", after checking that guests do not need more for collaboration.',
               references=['https://learn.microsoft.com/entra/identity/users/users-restrict-guest-permissions', BASELINE],
               mcsb=['PA-7'])
def guest_lookup(inv):
    if low(_authz(inv).get('guestUserRoleId')) == DEFAULT_GUEST_ROLE:
        yield Finding(_tenant(inv) + '/policies/authorizationPolicy', "Guests have the default directory access", tenant_id=inv.tenant_id)
