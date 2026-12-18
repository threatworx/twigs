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


POLICIES = '/backupPolicies?api-version=2023-04-01'
MIN_RETENTION_DAYS = 30
DAYS = {'days': 1, 'weeks': 7, 'months': 30, 'years': 365}


def _longest_retention(obj):
    """Longest retention (days) anywhere in a backup policy, whatever the workload type."""
    best = 0
    if isinstance(obj, dict):
        d = obj.get('retentionDuration')
        if isinstance(d, dict) and d.get('count'):
            best = int(d['count']) * DAYS.get(low(d.get('durationType')), 0)
        obj = obj.values()
    if isinstance(obj, (list, type({}.values()))):
        best = max([best] + [_longest_retention(x) for x in obj])
    return best


@check(id='azure-cspm-backup-004', service='Backup', rating=2,
       title='Backups are kept for less than %d days' % MIN_RETENTION_DAYS,
       description='A backup policy that protects at least one item in the Recovery Services vault keeps no recovery point for %d days or longer.' % MIN_RETENTION_DAYS,
       rationale='Ransomware and data corruption often stay unnoticed for weeks. By then, all short-lived backups may already contain the damage.',
       remediation='Increase the daily retention of the policy, or add weekly or monthly recovery points.',
       references=['https://learn.microsoft.com/azure/backup/backup-architecture', BASELINE],
       mcsb=['BR-1'])
def backup_retention(inv):
    for v, policies in inv.child_lists(inv.resources(RSV), POLICIES):
        for pol in policies:
            days = _longest_retention(pol.get('properties'))
            if p(pol, 'protectedItemsCount') and 0 < days < MIN_RETENTION_DAYS:
                yield Finding(v['id'], "Recovery Services vault %s: policy %s keeps backups for at most %d days (%s protected item(s))"
                              % (label(v), pol.get('name'), days, p(pol, 'protectedItemsCount')))
