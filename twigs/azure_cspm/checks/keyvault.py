"""Key Vault checks (control plane via Resource Graph, expiry via the Key Vault data plane)."""
import datetime

from ..core import check, Finding, NotEvaluated, p, g, low, is_true, label, parse_time

KV = 'microsoft.keyvault/vaults'
BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/key-vault-security-baseline'
DIAG = '/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview'
CERT_WARN_DAYS = 30


def _vaults(inv):
    return inv.resources(KV)


@check(id='azure-cspm-keyvault-001', service='Key Vault', rating=2,
       title='Key Vault uses access policies instead of Azure RBAC',
       description='The vault uses the legacy access policy permission model rather than Azure role-based access control.',
       rationale='Access policies are vault-wide, cannot be scoped to individual keys or secrets, and anyone with Contributor on the vault can grant themselves data access. Azure RBAC separates management and data permissions and supports PIM and Conditional Access.',
       remediation='Assign Key Vault data roles (e.g. Key Vault Secrets User) to the identities that need them, then switch the vault permission model to Azure RBAC: az keyvault update -n <vault> --enable-rbac-authorization true',
       references=['https://learn.microsoft.com/azure/key-vault/general/rbac-migration', BASELINE],
       mcsb=['PA-7'])
def rbac_model(inv):
    for kv in _vaults(inv):
        if not is_true(p(kv, 'enableRbacAuthorization')):
            yield Finding(kv['id'], "%s uses the access policy permission model" % label(kv))


@check(id='azure-cspm-keyvault-002', service='Key Vault', rating=3,
       title='Key Vault purge protection is not enabled',
       description='Deleted vaults and objects can be purged before the retention period ends.',
       rationale='Without purge protection a malicious or compromised administrator can permanently destroy keys, making data encrypted with them unrecoverable.',
       remediation='az keyvault update -n <vault> --enable-purge-protection true (this cannot be turned off again).',
       references=['https://learn.microsoft.com/azure/key-vault/general/soft-delete-overview', BASELINE],
       mcsb=['DP-8', 'BR-2'])
def purge_protection(inv):
    for kv in _vaults(inv):
        if not is_true(p(kv, 'enablePurgeProtection')):
            yield Finding(kv['id'], "%s does not have purge protection enabled" % label(kv))


@check(id='azure-cspm-keyvault-003', service='Key Vault', rating=3,
       title='Key Vault soft delete is disabled',
       description='The vault has soft delete turned off.',
       rationale='Deleted keys, secrets and certificates cannot be recovered without soft delete.',
       remediation='Soft delete is on by default for all vaults; re-create or update the vault with soft delete enabled.',
       references=['https://learn.microsoft.com/azure/key-vault/general/soft-delete-overview', BASELINE],
       mcsb=['DP-8'])
def soft_delete(inv):
    for kv in _vaults(inv):
        if p(kv, 'enableSoftDelete') is False:
            yield Finding(kv['id'], "%s has enableSoftDelete=false" % label(kv))


@check(id='azure-cspm-keyvault-004', service='Key Vault', rating=3,
       title='Key Vault is reachable from all networks',
       description='Public network access is enabled and the vault firewall allows all networks.',
       rationale='Restricting vault access to known networks or private endpoints limits the use of stolen credentials from outside the organisation.',
       remediation='Disable public network access and use a private endpoint, or set the vault firewall default action to Deny and allow only required networks.',
       references=['https://learn.microsoft.com/azure/key-vault/general/network-security', BASELINE],
       mcsb=['NS-2'])
def network_open(inv):
    for kv in _vaults(inv):
        public = low(p(kv, 'publicNetworkAccess') or 'Enabled') != 'disabled'
        action = low(p(kv, 'networkAcls.defaultAction') or 'Allow')
        if public and action == 'allow':
            yield Finding(kv['id'], "%s: publicNetworkAccess=%s, networkAcls.defaultAction=%s"
                          % (label(kv), p(kv, 'publicNetworkAccess') or 'not set (Enabled)', p(kv, 'networkAcls.defaultAction') or 'not set (Allow)'))


def has_log_setting(settings, categories=None):
    """True if any diagnostic setting sends at least one enabled log category (optionally one of categories)."""
    for s in settings or []:
        for log in p(s, 'logs') or []:
            if not is_true(log.get('enabled')):
                continue
            if categories is None:
                return True
            if low(log.get('category')) in categories or low(log.get('categoryGroup')) in ('audit', 'alllogs'):
                return True
    return False


@check(id='azure-cspm-keyvault-005', service='Key Vault', rating=2,
       title='Key Vault audit logging is not enabled',
       description='No diagnostic setting sends the vault AuditEvent logs to a Log Analytics workspace, storage account or event hub.',
       rationale='Without audit logs, access to keys and secrets cannot be investigated after an incident.',
       remediation='Create a diagnostic setting on the vault that sends the "audit" category group (AuditEvent) to a Log Analytics workspace.',
       references=['https://learn.microsoft.com/azure/key-vault/general/logging', BASELINE],
       mcsb=['LT-3'])
def audit_logging(inv):
    for kv, body in inv.children(_vaults(inv), DIAG):
        if not has_log_setting((body or {}).get('value'), ('auditevent',)):
            yield Finding(kv['id'], "%s has no diagnostic setting exporting AuditEvent logs" % label(kv))


def _data_plane(inv, collection):
    """Yield (vault, items) for vaults whose data plane could be read."""
    for kv in _vaults(inv):
        uri = p(kv, 'vaultUri')
        if not uri:
            continue
        try:
            yield kv, inv.vault_list(uri, collection)
        except NotEvaluated as e:
            inv.skip("%s %s: %s" % (kv.get('name'), collection, str(e)))


def _unmanaged_without_expiry(items):
    names = []
    for it in items:
        if is_true(it.get('managed')):
            continue
        attrs = it.get('attributes') or {}
        if attrs.get('enabled') is False:
            continue
        if not attrs.get('exp'):
            names.append((it.get('kid') or it.get('id') or '').rstrip('/').split('/')[-1])
    return names


@check(id='azure-cspm-keyvault-006', service='Key Vault', rating=2,
       title='Key Vault keys without an expiration date',
       description='Enabled keys in the vault have no expiration date.',
       rationale='Keys that never expire are never forced through rotation, increasing the impact of a compromised key.',
       remediation='Set an expiration date on each key and configure a key rotation policy.',
       references=['https://learn.microsoft.com/azure/key-vault/keys/how-to-configure-key-rotation', BASELINE],
       mcsb=['DP-6'], permissions='Key Vault Reader (data plane metadata) and network access to the vault')
def key_expiry(inv):
    for kv, items in _data_plane(inv, 'keys'):
        names = _unmanaged_without_expiry(items)
        if names:
            yield Finding(kv['id'], "%s: %d key(s) without expiration: %s" % (label(kv), len(names), ', '.join(sorted(names)[:25])))


@check(id='azure-cspm-keyvault-007', service='Key Vault', rating=2,
       title='Key Vault secrets without an expiration date',
       description='Enabled secrets in the vault have no expiration date.',
       rationale='Secrets that never expire tend never to be rotated; a leaked secret then remains usable indefinitely.',
       remediation='Set an expiration date on each secret and rotate secrets before they expire.',
       references=['https://learn.microsoft.com/azure/key-vault/secrets/tutorial-rotation', BASELINE],
       mcsb=['IM-8'], permissions='Key Vault Reader (data plane metadata) and network access to the vault')
def secret_expiry(inv):
    for kv, items in _data_plane(inv, 'secrets'):
        names = _unmanaged_without_expiry(items)
        if names:
            yield Finding(kv['id'], "%s: %d secret(s) without expiration: %s" % (label(kv), len(names), ', '.join(sorted(names)[:25])))


@check(id='azure-cspm-keyvault-008', service='Key Vault', rating=3,
       title='Key Vault certificates expired or expiring soon',
       description='Enabled certificates in the vault have expired or expire within %d days.' % CERT_WARN_DAYS,
       rationale='Expired certificates cause outages and are often replaced in a hurry with weaker temporary configurations.',
       remediation='Renew the certificates, and configure automatic renewal through an integrated certificate authority or lifetime actions.',
       references=['https://learn.microsoft.com/azure/key-vault/certificates/overview-renew-certificate', BASELINE],
       mcsb=['DP-7'], permissions='Key Vault Reader (data plane metadata) and network access to the vault')
def cert_expiry(inv):
    limit = datetime.datetime.utcnow() + datetime.timedelta(days=CERT_WARN_DAYS)
    for kv, items in _data_plane(inv, 'certificates'):
        bad = []
        for it in items:
            attrs = it.get('attributes') or {}
            if attrs.get('enabled') is False:
                continue
            exp = parse_time(attrs.get('exp'))
            if exp is not None and exp < limit:
                bad.append("%s (expires %s)" % ((it.get('id') or '').rstrip('/').split('/')[-1], exp.strftime('%Y-%m-%d')))
        if bad:
            yield Finding(kv['id'], "%s: %s" % (label(kv), ', '.join(sorted(bad)[:25])))


ARM_KV = '?api-version=2023-07-01'


@check(id='azure-cspm-keyvault-009', service='Key Vault', rating=1,
       title='Key Vault keys are not rotated automatically',
       description='Enabled keys in the vault have no rotation policy that rotates them automatically. Keys that belong to certificates are skipped, because they are renewed with the certificate.',
       rationale='Keys that depend on someone remembering to rotate them are often never rotated, so a leaked key stays useful.',
       remediation='Add a rotation policy with a rotate action to each key, after checking that the applications use the latest key version: az keyvault key rotation-policy update --vault-name <vault> -n <key> --value <policy.json>',
       references=['https://learn.microsoft.com/azure/key-vault/keys/how-to-configure-key-rotation', BASELINE],
       mcsb=['DP-6'])
def key_rotation(inv):
    # the management API is used, so this works for vaults behind a firewall as well
    for kv, keys in inv.child_lists(_vaults(inv), '/keys' + ARM_KV):
        names = []
        for key, body in inv.children([k for k in keys if p(k, 'attributes.enabled') is not False], ARM_KV):
            actions = [low(g(a, 'action.type')) for a in p(body or {}, 'rotationPolicy.lifetimeActions') or []]
            if 'rotate' not in actions:
                names.append(key['name'])
        if not names:
            continue
        for _, secrets in inv.child_lists([kv], '/secrets' + ARM_KV):
            certs = set(low(s.get('name')) for s in secrets
                        if low(p(s, 'contentType')) in ('application/x-pkcs12', 'application/x-pem-file'))
            names = sorted(n for n in names if low(n) not in certs)
            if names:
                yield Finding(kv['id'], "%s: %d key(s) without automatic rotation: %s" % (label(kv), len(names), ', '.join(names[:25])))
