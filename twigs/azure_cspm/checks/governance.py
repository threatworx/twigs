"""Governance and Azure RBAC checks."""
import json

from ..core import check, Finding, NotEvaluated, p, low, label, sub_of, name_of
from .compute import _managed_elsewhere

BASELINE = 'https://learn.microsoft.com/azure/role-based-access-control/best-practices'
OWNER = '8e3af657-a8ff-443c-a75c-2fe8c4bcb635'
PRIVILEGED = {
    OWNER: 'Owner',
    'b24988ac-6180-42a0-ab88-20f7382dd24c': 'Contributor',
    '18d7d88d-d408-4fb0-b8d1-6b66bdd2d9f9': 'User Access Administrator',
    'f58310d9-a9f6-439a-9e8d-f62e7b41a168': 'Role Based Access Control Administrator',
}
MAX_OWNERS = 3
MG_PREFIX = '/providers/microsoft.management/managementgroups/'


def _assignments(inv):
    return inv.resources('microsoft.authorization/roleassignments', table='authorizationresources')


def _role_guid(a):
    return low(name_of(p(a, 'roleDefinitionId')))


def _scope(a):
    return low(p(a, 'scope')).rstrip('/')


def _applies_to_sub(inv, scope, sub):
    """True if an assignment / policy at 'scope' applies to the whole subscription."""
    if scope == '/subscriptions/' + sub or scope == '/':
        return True
    if scope.startswith(MG_PREFIX):
        return scope[len(MG_PREFIX):] in inv.mg_ancestors(sub)
    return False


def _owners(inv, sub, direct_only):
    out = []
    for a in _assignments(inv):
        if _role_guid(a) != OWNER:
            continue
        scope = _scope(a)
        if direct_only and scope != '/subscriptions/' + sub:
            continue
        if _applies_to_sub(inv, scope, sub):
            out.append(a)
    return out


@check(id='azure-cspm-governance-001', service='Governance', rating=2,
       title='Too many Owner role assignments on the subscription',
       description='More than %d principals are directly assigned the Owner role at subscription scope.' % MAX_OWNERS,
       rationale='Every Owner can change any resource and grant access to others. A large number of Owners increases the chance that one of them is compromised.',
       remediation='Reduce standing Owner assignments; use Contributor plus least-privilege roles, and Privileged Identity Management for just-in-time elevation.',
       references=[BASELINE, 'https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-configure'],
       mcsb=['PA-1'])
def too_many_owners(inv):
    for sub in inv.sub_ids:
        owners = _owners(inv, sub, True)
        if len(owners) > MAX_OWNERS:
            yield Finding('/subscriptions/' + sub, "Subscription %s has %d direct Owner assignments" % (inv.sub_name(sub), len(owners)))


@check(id='azure-cspm-governance-002', service='Governance', rating=1,
       title='Subscription has fewer than two Owners',
       description='Fewer than two principals hold the Owner role on the subscription (directly or through a management group).',
       rationale='A single Owner is a single point of failure for administration and emergency access.',
       remediation='Assign a second Owner, for example an emergency access group managed through Privileged Identity Management.',
       references=[BASELINE],
       mcsb=['PA-1'])
def too_few_owners(inv):
    for sub in inv.sub_ids:
        owners = set(low(p(a, 'principalId')) for a in _owners(inv, sub, False))
        if len(owners) < 2:
            yield Finding('/subscriptions/' + sub, "Subscription %s has %d Owner(s) visible to the scanner" % (inv.sub_name(sub), len(owners)))


def _custom_roles(inv):
    return [r for r in inv.resources('microsoft.authorization/roledefinitions', table='authorizationresources')
            if low(p(r, 'type')) == 'customrole']


def _role_subs(inv, role):
    """Subscriptions where a custom role can be assigned."""
    subs = set()
    for scope in p(role, 'assignableScopes') or []:
        scope = low(scope).rstrip('/')
        for sub in inv.sub_ids:
            if scope == '/subscriptions/' + sub or scope.startswith('/subscriptions/' + sub + '/') or _applies_to_sub(inv, scope, sub):
                subs.add(sub)
    if not subs and sub_of(role['id']) in inv.sub_ids:
        subs.add(sub_of(role['id']))
    return sorted(subs)


def _actions(role):
    acts = []
    for perm in p(role, 'permissions') or []:
        acts.extend(low(a) for a in perm.get('actions') or [])
    return acts


@check(id='azure-cspm-governance-003', service='Governance', rating=3,
       title='Custom role grants all actions (*)',
       description='A custom role definition includes the "*" action, making it equivalent to Owner for the scopes it can be assigned at.',
       rationale='Custom roles with full permissions hide Owner-level access behind an innocuous role name and bypass reviews that focus on built-in privileged roles.',
       remediation='Replace "*" with the specific actions the role needs, or use a built-in role.',
       references=['https://learn.microsoft.com/azure/role-based-access-control/custom-roles', BASELINE],
       mcsb=['PA-7'])
def custom_role_wildcard(inv):
    for role in _custom_roles(inv):
        if '*' in _actions(role):
            for sub in _role_subs(inv, role):
                yield Finding(role['id'], "Custom role '%s' allows all actions" % p(role, 'roleName'), subscription_id=sub)


@check(id='azure-cspm-governance-004', service='Governance', rating=2,
       title='Custom role can manage role assignments',
       description='A custom role definition allows writing role assignments or role definitions (Microsoft.Authorization/*).',
       rationale='Anyone holding the role can grant themselves or others any access, so it is as powerful as User Access Administrator.',
       remediation='Remove Microsoft.Authorization write actions from the custom role unless it is intended as an access administration role, and restrict who holds it.',
       references=['https://learn.microsoft.com/azure/role-based-access-control/custom-roles', BASELINE],
       mcsb=['PA-7'])
def custom_role_authz(inv):
    risky = ('microsoft.authorization/*', 'microsoft.authorization/roleassignments/write',
             'microsoft.authorization/roleassignments/*', 'microsoft.authorization/roledefinitions/write',
             'microsoft.authorization/roledefinitions/*', '*/write')
    for role in _custom_roles(inv):
        acts = _actions(role)
        if '*' in acts:
            continue
        hits = [a for a in acts if a in risky]
        if hits:
            for sub in _role_subs(inv, role):
                yield Finding(role['id'], "Custom role '%s' allows %s" % (p(role, 'roleName'), ', '.join(hits)), subscription_id=sub)


def _directory(inv):
    """{principal id: directory object} via Microsoft Graph for all role assignment principals."""
    ids = [low(p(a, 'principalId')) for a in _assignments(inv)
           if low(p(a, 'principalType')) in ('user', 'group', 'serviceprincipal')]
    return inv.graph_objects(ids)


def _sub_for(inv, a):
    s = sub_of(_scope(a))
    if s:
        return [s] if s in inv.sub_ids else []
    return [sub for sub in inv.sub_ids if _applies_to_sub(inv, _scope(a), sub)]


@check(id='azure-cspm-governance-005', service='Governance', rating=1,
       title='Role assignment for a deleted identity',
       description='An Azure role assignment refers to a user, group or service principal that no longer exists in Microsoft Entra ID.',
       rationale='Orphaned assignments clutter access reviews and hide which access is real.',
       remediation='Remove role assignments whose principal shows as "Identity not found" in Access control (IAM).',
       references=['https://learn.microsoft.com/azure/role-based-access-control/troubleshooting'],
       mcsb=['PA-4'], permissions='Microsoft Graph Directory.Read.All (application)')
def orphaned_assignments(inv):
    found = _directory(inv)
    for a in _assignments(inv):
        pid = low(p(a, 'principalId'))
        if low(p(a, 'principalType')) in ('user', 'group', 'serviceprincipal') and pid not in found:
            for sub in _sub_for(inv, a):
                yield Finding(a['id'], "Role assignment at %s for deleted principal %s (%s)"
                              % (p(a, 'scope'), pid, p(a, 'principalType')), subscription_id=sub)


@check(id='azure-cspm-governance-006', service='Governance', rating=4,
       title='Guest user holds a privileged Azure role',
       description='A guest (external) user is assigned Owner, Contributor, User Access Administrator or Role Based Access Control Administrator.',
       rationale='Guest accounts are managed by another organisation whose security controls, joiners/leavers process and MFA policies you do not control.',
       remediation='Remove privileged role assignments from guest users, or replace them with member accounts subject to your own controls and PIM.',
       references=['https://learn.microsoft.com/entra/external-id/what-is-b2b', BASELINE],
       mcsb=['PA-1'], permissions='Microsoft Graph Directory.Read.All (application)')
def guest_privileged(inv):
    found = _directory(inv)
    for a in _assignments(inv):
        role = PRIVILEGED.get(_role_guid(a))
        if not role or low(p(a, 'principalType')) != 'user':
            continue
        obj = found.get(low(p(a, 'principalId')))
        if not obj:
            continue
        upn = obj.get('userPrincipalName') or ''
        if low(obj.get('userType')) == 'guest' or '#ext#' in low(upn):
            for sub in _sub_for(inv, a):
                yield Finding(a['id'], "Guest %s holds %s at %s" % (upn or obj.get('displayName'), role, p(a, 'scope')), subscription_id=sub)


@check(id='azure-cspm-governance-007', service='Governance', rating=2,
       title='No Azure Policy assignment applies to the subscription',
       description='No policy or initiative is assigned to the subscription or to any of its management groups.',
       rationale='Without Azure Policy, guardrails and continuous compliance evaluation (including the Microsoft cloud security benchmark initiative used by Defender for Cloud) are not in place.',
       remediation='Assign at least the Microsoft cloud security benchmark initiative (Defender for Cloud does this automatically when enabled) plus organisational guardrail policies.',
       references=['https://learn.microsoft.com/azure/governance/policy/overview'],
       mcsb=['PV-1'])
def policy_assignments(inv):
    scopes = [low(p(x, 'scope')).rstrip('/') for x in
              inv.resources('microsoft.authorization/policyassignments', table='policyresources')]
    for sub in inv.sub_ids:
        if not any(_applies_to_sub(inv, s, sub) for s in scopes):
            yield Finding('/subscriptions/' + sub, "Subscription %s has no Azure Policy assignment" % inv.sub_name(sub))



LOCKS = '/subscriptions/{sub}/providers/Microsoft.Authorization/locks?api-version=2016-09-01'
# resources whose deletion loses data, keys or backups
LOCK_TYPES = {
    'microsoft.keyvault/vaults': 'Key vault',
    'microsoft.storage/storageaccounts': 'Storage account',
    'microsoft.recoveryservices/vaults': 'Recovery Services vault',
    'microsoft.dataprotection/backupvaults': 'Backup vault',
    'microsoft.sql/servers': 'SQL server',
    'microsoft.sql/managedinstances': 'SQL Managed Instance',
    'microsoft.dbforpostgresql/flexibleservers': 'PostgreSQL server',
    'microsoft.dbformysql/flexibleservers': 'MySQL server',
    'microsoft.documentdb/databaseaccounts': 'Cosmos DB account',
}


def lock_covers(scopes, resource_id):
    """Locks are inherited: one on the subscription, resource group or resource itself protects the resource."""
    rid = low(resource_id)
    return any(rid == s or rid.startswith(s + '/') for s in scopes)


@check(id='azure-cspm-governance-008', service='Governance', rating=2,
       title='Data or key store has no resource lock',
       description='No CanNotDelete or ReadOnly lock on the resource, its resource group or the subscription protects this vault, database server or storage account from deletion.',
       rationale='Deleting one of these resources can destroy data, encryption keys or backups. A lock stops accidental deletion, and adds a step that shows up in the activity log when someone removes it on purpose.',
       remediation='az lock create --name do-not-delete --lock-type CanNotDelete --resource <resource id> (or put the lock on the resource group). Resources that are disposable can be accepted as they are.',
       references=['https://learn.microsoft.com/azure/azure-resource-manager/management/lock-resources'],
       mcsb=['AM-3'])
def resource_locks(inv):
    by_sub = {}
    for r in inv.resources(*sorted(LOCK_TYPES)):
        if not _managed_elsewhere(r):
            by_sub.setdefault(sub_of(r['id']), []).append(r)
    for sub, locks in inv.per_subscription(LOCKS, [s for s in inv.sub_ids if s in by_sub]):
        scopes = [low(x.get('id')).split('/providers/microsoft.authorization/locks/', 1)[0] for x in locks]
        for r in by_sub[sub]:
            if not lock_covers(scopes, r['id']):
                yield Finding(r['id'], "%s %s has no lock" % (LOCK_TYPES[low(r.get('type'))], label(r)))


LOCATION_POLICY = 'e56962a6-4747-49cd-b67b-bf8b01975c4c'   # built-in: Allowed locations
VM_SIZE_POLICY = 'cccc23c7-8427-4f53-ad12-b6a63eb452b3'    # built-in: Allowed virtual machine size SKUs
POLICY_API = '?api-version=2021-06-01'


def policy_limits(inv, definition_id):
    """Which of {'regions', 'VM sizes'} a policy or initiative restricts. Built-ins are matched by ID;
    custom policies by looking for a deny rule on location or VM size."""
    did = low(definition_id)
    if '/policysetdefinitions/' in did:
        out = set()
        for member in p(inv.get(definition_id + POLICY_API) or {}, 'policyDefinitions') or []:
            out |= policy_limits(inv, member.get('policyDefinitionId') or '')
        return out
    if name_of(did) == LOCATION_POLICY:
        return {'regions'}
    if name_of(did) == VM_SIZE_POLICY:
        return {'VM sizes'}
    if did.startswith('/providers/microsoft.authorization/'):
        return set()   # any other built-in
    props = (inv.get(definition_id + POLICY_API) or {}).get('properties') or {}
    rule = low(json.dumps([props.get('policyRule'), props.get('parameters')]))
    if '"deny"' not in rule:
        return set()
    out = set()
    if '"field": "location"' in rule:
        out.add('regions')
    if 'microsoft.compute/virtualmachines/sku.name' in rule or 'hardwareprofile.vmsize' in rule:
        out.add('VM sizes')
    return out


@check(id='azure-cspm-governance-009', service='Governance', rating=2,
       title='No policy limits regions or VM sizes',
       description='No enforced Azure Policy assignment restricts the regions, or the VM sizes, that can be used in the subscription.',
       rationale='These two policies limit what someone with stolen access can do: mining depends on large machines in any region with free quota. They also prevent expensive mistakes.',
       remediation='Assign the built-in policies "Allowed locations" and "Allowed virtual machine size SKUs" to the subscription or its management group, listing only what your teams and CycleCloud clusters use.',
       references=['https://learn.microsoft.com/azure/governance/policy/samples/built-in-policies', 'https://learn.microsoft.com/azure/governance/policy/overview'],
       mcsb=['AM-2', 'PV-1'])
def policy_guardrails(inv):
    assignments = inv.resources('microsoft.authorization/policyassignments', table='policyresources')
    for sub in inv.sub_ids:
        found, unread = set(), []
        for a in assignments:
            if low(p(a, 'enforcementMode') or 'Default') != 'default' or not _applies_to_sub(inv, low(p(a, 'scope')).rstrip('/'), sub):
                continue
            if not p(a, 'policyDefinitionId'):
                continue
            try:
                found |= policy_limits(inv, p(a, 'policyDefinitionId'))
            except NotEvaluated:
                unread.append(a.get('name') or a['id'])
        missing = [x for x in ('regions', 'VM sizes') if x not in found]
        if missing and unread:
            inv.skip("subscription %s: policy definition not readable for: %s" % (inv.sub_name(sub), ', '.join(unread)))
        elif missing:
            yield Finding('/subscriptions/' + sub, "Subscription %s has no enforced policy limiting: %s" % (inv.sub_name(sub), ', '.join(missing)))
