"""Recovery Services vault and Backup vault checks."""
from ..core import check, Finding, p, low, label

RSV = 'microsoft.recoveryservices/vaults'
BV = 'microsoft.dataprotection/backupvaults'
BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/azure-backup-security-baseline'
VAULT_CONFIG = '/backupconfig/vaultconfig?api-version=2023-04-01'


@check(id='azure-cspm-backup-001', service='Backup', rating=3,
       title='Backup vault soft delete is disabled',
       description='Soft delete is turned off on the Recovery Services vault or Backup vault.',
       rationale='Attackers (and ransomware operators) delete backups before encrypting data. Soft delete keeps deleted backups recoverable.',
       remediation='Enable soft delete (preferably "always on") in the vault Properties > Security settings.',
       references=['https://learn.microsoft.com/azure/backup/backup-azure-enhanced-soft-delete-about', BASELINE],
       mcsb=['BR-2'])
def soft_delete(inv):
    unknown = []
    for v in inv.resources(RSV):
        state = p(v, 'securitySettings.softDeleteSettings.softDeleteState')
        if state is None:
            unknown.append(v)
        elif low(state) == 'disabled':
            yield Finding(v['id'], "Recovery Services vault %s has soft delete disabled" % label(v))
    for v, body in inv.children(unknown, VAULT_CONFIG):
        if low(p(body or {}, 'softDeleteFeatureState')) == 'disabled':
            yield Finding(v['id'], "Recovery Services vault %s has soft delete disabled" % label(v))
    for v in inv.resources(BV):
        if low(p(v, 'securitySettings.softDeleteSettings.state')) == 'off':
            yield Finding(v['id'], "Backup vault %s has soft delete disabled" % label(v))


@check(id='azure-cspm-backup-002', service='Backup', rating=1,
       title='Backup vault immutability is not enabled',
       description='Immutable vault is not enabled on the Recovery Services vault or Backup vault.',
       rationale='Immutability prevents operations that could cause loss of recovery points, such as reducing retention or stopping protection with delete.',
       remediation='Enable immutability on the vault (and lock it once validated).',
       references=['https://learn.microsoft.com/azure/backup/backup-azure-immutable-vault-concept', BASELINE],
       mcsb=['BR-2'])
def immutability(inv):
    for v in inv.resources(RSV, BV):
        state = p(v, 'securitySettings.immutabilitySettings.state') or 'Disabled'
        if low(state) == 'disabled':
            yield Finding(v['id'], "Vault %s immutability is disabled" % label(v))


@check(id='azure-cspm-backup-003', service='Backup', rating=1,
       title='Geo-redundant backup vault without cross region restore',
       description='The Recovery Services vault stores backups geo-redundantly but cross region restore is disabled.',
       rationale='Without cross region restore, geo-replicated backups can only be used after Microsoft declares a regional disaster.',
       remediation='Enable Cross Region Restore in the vault Properties > Backup configuration.',
       references=['https://learn.microsoft.com/azure/backup/backup-create-recovery-services-vault#set-cross-region-restore', BASELINE],
       mcsb=['BR-1'])
def cross_region_restore(inv):
    for v in inv.resources(RSV):
        if low(p(v, 'redundancySettings.standardTierStorageRedundancy')) == 'georedundant' and \
                low(p(v, 'redundancySettings.crossRegionRestore')) != 'enabled':
            yield Finding(v['id'], "Recovery Services vault %s has cross region restore disabled" % label(v))
