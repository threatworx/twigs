"""Storage account checks."""
from ..core import check, Finding, p, low, is_true, label
from .compute import cyclecloud

SA = 'microsoft.storage/storageaccounts'
BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/storage-security-baseline'
BLOB_SVC = '/blobServices/default?api-version=2023-01-01'


def _accounts(inv):
    return inv.resources(SA)


def _not_lockers(inv):
    """Accounts without a CycleCloud locker check covering the same setting."""
    cc = cyclecloud(inv)
    return [sa for sa in _accounts(inv) if low(sa['id']) not in cc.locker_ids]


@check(id='azure-cspm-storage-001', service='Storage', rating=3,
       title='Storage account accepts unencrypted HTTP requests',
       description='The storage account does not require secure transfer, so requests over plain HTTP are accepted.',
       rationale='Data and shared access signatures sent over HTTP can be read or changed by anyone on the network path.',
       remediation='Enable "Secure transfer required": az storage account update -n <account> -g <rg> --https-only true',
       references=['https://learn.microsoft.com/azure/storage/common/storage-require-secure-transfer', BASELINE],
       mcsb=['DP-3'])
def https_only(inv):
    for sa in _not_lockers(inv):
        if p(sa, 'supportsHttpsTrafficOnly') is False:
            yield Finding(sa['id'], "%s has supportsHttpsTrafficOnly=false" % label(sa))


@check(id='azure-cspm-storage-002', service='Storage', rating=3,
       title='Storage account allows TLS versions older than 1.2',
       description='The minimum TLS version of the storage account is TLS 1.0 or 1.1 (or not set, which defaults to TLS 1.0 on older accounts).',
       rationale='TLS 1.0 and 1.1 have known weaknesses and are no longer considered secure.',
       remediation='az storage account update -n <account> -g <rg> --min-tls-version TLS1_2',
       references=['https://learn.microsoft.com/azure/storage/common/transport-layer-security-configure-minimum-version', BASELINE],
       mcsb=['DP-3'])
def min_tls(inv):
    for sa in _not_lockers(inv):
        tls = p(sa, 'minimumTlsVersion') or 'TLS1_0'
        if tls in ('TLS1_0', 'TLS1_1'):
            yield Finding(sa['id'], "%s has minimumTlsVersion=%s" % (label(sa), tls))


@check(id='azure-cspm-storage-003', service='Storage', rating=4,
       title='Storage account permits anonymous blob access',
       description='The storage account does not block anonymous (public) read access to blob containers.',
       rationale='With account-level anonymous access allowed, a single container set to public exposes its data to anyone on the Internet without authentication.',
       remediation='az storage account update -n <account> -g <rg> --allow-blob-public-access false (check first that no application relies on anonymous access).',
       references=['https://learn.microsoft.com/azure/storage/blobs/anonymous-read-access-prevent', BASELINE],
       mcsb=['DP-2', 'NS-2'])
def anonymous_access(inv):
    for sa in _not_lockers(inv):
        if low(sa.get('kind')) in ('filestorage',):
            continue
        if p(sa, 'allowBlobPublicAccess') is not False:
            yield Finding(sa['id'], "%s has allowBlobPublicAccess=%s" % (label(sa), p(sa, 'allowBlobPublicAccess', 'not set (allowed)')))


@check(id='azure-cspm-storage-004', service='Storage', rating=2,
       title='Storage account allows shared key authorization',
       description='Requests signed with the storage account access keys (and SAS tokens derived from them) are accepted.',
       rationale='Account keys give full access to all data, are not tied to an identity and are easy to leak. Microsoft Entra ID authorization provides per-identity access and auditing.',
       remediation='Move clients to Microsoft Entra ID authorization, then: az storage account update -n <account> -g <rg> --allow-shared-key-access false',
       references=['https://learn.microsoft.com/azure/storage/common/shared-key-authorization-prevent', BASELINE],
       mcsb=['IM-1'])
def shared_key(inv):
    for sa in _not_lockers(inv):
        if p(sa, 'allowSharedKeyAccess') is not False:
            yield Finding(sa['id'], "%s has allowSharedKeyAccess=%s" % (label(sa), p(sa, 'allowSharedKeyAccess', 'not set (allowed)')))


@check(id='azure-cspm-storage-005', service='Storage', rating=3,
       title='Storage account is reachable from all networks',
       description='Public network access is enabled and the storage firewall default action is Allow.',
       rationale='Any client on the Internet holding a key, SAS or token can reach the account. Restricting networks limits the impact of leaked credentials.',
       remediation='Set the firewall default action to Deny and allow only required virtual networks / IP ranges, or disable public network access and use private endpoints.',
       references=['https://learn.microsoft.com/azure/storage/common/storage-network-security', BASELINE],
       mcsb=['NS-2'])
def network_open(inv):
    for sa in _not_lockers(inv):
        public = low(p(sa, 'publicNetworkAccess') or 'Enabled') != 'disabled'
        action = low(p(sa, 'networkAcls.defaultAction') or 'Allow')
        if public and action == 'allow':
            yield Finding(sa['id'], "%s: publicNetworkAccess=%s, networkAcls.defaultAction=%s"
                          % (label(sa), p(sa, 'publicNetworkAccess') or 'not set (Enabled)', p(sa, 'networkAcls.defaultAction') or 'Allow'))


def _blob_services(inv):
    accounts = [sa for sa in _accounts(inv) if low(sa.get('kind')) not in ('filestorage',)]
    return inv.children(accounts, BLOB_SVC)


@check(id='azure-cspm-storage-006', service='Storage', rating=2,
       title='Blob soft delete is not enabled',
       description='Deleted or overwritten blobs in the storage account cannot be recovered because blob soft delete is disabled.',
       rationale='Soft delete protects against accidental deletion and against attackers or ransomware deleting data.',
       remediation='Enable blob soft delete (7 days or more): az storage account blob-service-properties update -n <account> -g <rg> --enable-delete-retention true --delete-retention-days 14',
       references=['https://learn.microsoft.com/azure/storage/blobs/soft-delete-blob-overview', BASELINE],
       mcsb=['BR-1'])
def blob_soft_delete(inv):
    for sa, svc in _blob_services(inv):
        if not is_true(p(svc or {}, 'deleteRetentionPolicy.enabled')):
            yield Finding(sa['id'], "%s: blob soft delete is disabled" % label(sa))


@check(id='azure-cspm-storage-007', service='Storage', rating=2,
       title='Container soft delete is not enabled',
       description='Deleted blob containers in the storage account cannot be recovered because container soft delete is disabled.',
       rationale='Deleting a container removes all blobs in it at once. Container soft delete allows the container and its data to be restored.',
       remediation='az storage account blob-service-properties update -n <account> -g <rg> --enable-container-delete-retention true --container-delete-retention-days 14',
       references=['https://learn.microsoft.com/azure/storage/blobs/soft-delete-container-overview', BASELINE],
       mcsb=['BR-1'])
def container_soft_delete(inv):
    for sa, svc in _blob_services(inv):
        if not is_true(p(svc or {}, 'containerDeleteRetentionPolicy.enabled')):
            yield Finding(sa['id'], "%s: container soft delete is disabled" % label(sa))


@check(id='azure-cspm-storage-008', service='Storage', rating=2,
       title='Storage account allows cross-tenant object replication',
       description='Object replication policies on this account may copy data to storage accounts in other Microsoft Entra tenants.',
       rationale='Cross-tenant replication can be used to silently copy data out of the organisation.',
       remediation='az storage account update -n <account> -g <rg> --allow-cross-tenant-replication false',
       references=['https://learn.microsoft.com/azure/storage/blobs/object-replication-prevent-cross-tenant-policies', BASELINE],
       mcsb=['DP-2'])
def cross_tenant_replication(inv):
    for sa in _accounts(inv):
        if low(sa.get('kind')) in ('filestorage',):
            continue
        if p(sa, 'allowCrossTenantReplication') is not False:
            yield Finding(sa['id'], "%s has allowCrossTenantReplication=%s"
                          % (label(sa), p(sa, 'allowCrossTenantReplication', 'not set (allowed on older accounts)')))


@check(id='azure-cspm-storage-009', service='Storage', rating=1,
       title='Storage account key expiration policy is not set',
       description='Shared key access is allowed but no key expiration policy (rotation reminder) is configured.',
       rationale='Account keys that are never rotated remain valid indefinitely if leaked.',
       remediation='Set a key expiration period, e.g. az storage account update -n <account> -g <rg> --key-exp-days 90, and rotate keys regularly (or disable shared key access).',
       references=['https://learn.microsoft.com/azure/storage/common/storage-account-keys-manage', BASELINE],
       mcsb=['IM-8'])
def key_expiration(inv):
    for sa in _accounts(inv):
        if p(sa, 'allowSharedKeyAccess') is False:
            continue
        if not p(sa, 'keyPolicy.keyExpirationPeriodInDays'):
            yield Finding(sa['id'], "%s has no key expiration policy" % label(sa))


@check(id='azure-cspm-storage-010', service='Storage', rating=1,
       title='Blob versioning is not enabled',
       description='The storage account does not keep earlier versions of blobs when they are changed or deleted. Accounts with a hierarchical namespace are skipped because they do not support versioning.',
       rationale='Versioning lets you restore data after it was overwritten by mistake or encrypted by ransomware.',
       remediation='az storage account blob-service-properties update -n <account> -g <rg> --enable-versioning true. Add a lifecycle rule that deletes old versions to limit the cost.',
       references=['https://learn.microsoft.com/azure/storage/blobs/versioning-overview', BASELINE],
       mcsb=['BR-1'])
def blob_versioning(inv):
    for sa, svc in _blob_services(inv):
        if not is_true(p(sa, 'isHnsEnabled')) and not is_true(p(svc or {}, 'isVersioningEnabled')):
            yield Finding(sa['id'], "%s: blob versioning is disabled" % label(sa))


FILE_SVC = '/fileServices/default?api-version=2023-01-01'
FILE_SHARES = '/fileServices/default/shares?api-version=2023-01-01'


def _file_services(inv):
    """[(account, file service settings)] for accounts that contain SMB file shares."""
    accounts = [sa for sa in _accounts(inv) if low(sa.get('kind')) not in ('blobstorage', 'blockblobstorage')]
    used = [sa for sa, shares in inv.child_lists(accounts, FILE_SHARES)
            if any(low(p(s, 'enabledProtocols') or 'SMB') == 'smb' for s in shares)]
    return inv.children(used, FILE_SVC)


@check(id='azure-cspm-storage-011', service='Storage', rating=2,
       title='File share soft delete is not enabled',
       description='The storage account contains file shares, and a deleted share cannot be recovered because soft delete for file shares is disabled.',
       rationale='Deleting a share removes all its files at once. Soft delete allows the share to be restored after a mistake or an attack.',
       remediation='az storage account file-service-properties update -n <account> -g <rg> --enable-delete-retention true --delete-retention-days 14',
       references=['https://learn.microsoft.com/azure/storage/files/storage-files-prevent-file-share-deletion', BASELINE],
       mcsb=['BR-1'])
def share_soft_delete(inv):
    for sa, svc in _file_services(inv):
        if not is_true(p(svc or {}, 'shareDeleteRetentionPolicy.enabled')):
            yield Finding(sa['id'], "%s: soft delete for file shares is disabled" % label(sa))


@check(id='azure-cspm-storage-012', service='Storage', rating=1,
       title='File shares accept older SMB versions or encryption',
       description='The storage account contains file shares and accepts SMB versions older than 3.1.1, or SMB channel encryption weaker than AES-256-GCM. Azure accepts all of them unless the settings are changed.',
       rationale='SMB 3.1.1 protects the connection setup against downgrade attacks, and AES-256-GCM is the strongest encryption offered.',
       remediation='After checking that all clients support it: az storage account file-service-properties update -n <account> -g <rg> --versions SMB3.1.1 --channel-encryption AES-256-GCM',
       references=['https://learn.microsoft.com/azure/storage/files/files-smb-protocol', BASELINE],
       mcsb=['DP-3'])
def smb_settings(inv):
    for sa, svc in _file_services(inv):
        bad = []
        for prop, name, wanted in (('versions', 'SMB versions', 'smb3.1.1'), ('channelEncryption', 'channel encryption', 'aes-256-gcm')):
            value = p(svc or {}, 'protocolSettings.smb.' + prop)
            allowed = [x for x in low(value).split(';') if x]
            if not allowed or any(x != wanted for x in allowed):
                bad.append('%s: %s' % (name, value or 'all (default)'))
        if bad:
            yield Finding(sa['id'], "%s: %s" % (label(sa), '; '.join(bad)))
