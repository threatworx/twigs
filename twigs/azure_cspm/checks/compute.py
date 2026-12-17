"""Virtual machine, scale set and managed disk checks."""
from ..core import check, Finding, NotEvaluated, p, g, low, is_true, label, rg_of, sub_of

BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/virtual-machines-linux-security-baseline'
VM = 'microsoft.compute/virtualmachines'
VMSS = 'microsoft.compute/virtualmachinescalesets'
CC_TAGS = ('cyclecloudcluster', 'clusterid')


def _tags(r):
    return dict((low(k), v) for k, v in (r.get('tags') or {}).items())


# --------------------------------------------------------------------------
# Azure CycleCloud detection (shared with the cyclecloud, network, storage and cost packs)
# --------------------------------------------------------------------------
def is_cc_server(vm):
    """VM created from the Azure CycleCloud marketplace image."""
    img = p(vm, 'storageProfile.imageReference') or {}
    return low(img.get('publisher')) == 'azurecyclecloud' or 'cyclecloud' in low(img.get('offer'))


def cc_cluster(r):
    """Cluster name for a VM / scale set that CycleCloud created, else None.
    CycleCloud tags every node with 'CycleCloudCluster' (8.2+) or 'ClusterId' (older)."""
    tags = _tags(r)
    for t in CC_TAGS:
        if tags.get(t):
            return tags.get('clustername') or tags.get(t)
    return None


class CycleCloud(object):
    """CycleCloud servers, cluster nodes and locker storage accounts in the scanned subscriptions."""
    def __init__(self, inv):
        vms = inv.resources(VM)
        self.servers = [vm for vm in vms if is_cc_server(vm)]
        self.nodes = [(vm, cc_cluster(vm), False) for vm in vms if not is_cc_server(vm) and cc_cluster(vm)]
        self.nodes += [(ss, cc_cluster(ss), True) for ss in inv.resources(VMSS) if cc_cluster(ss)]
        server_rgs = set((sub_of(vm['id']), rg_of(vm['id'])) for vm in self.servers)
        self.lockers = [sa for sa in inv.resources('microsoft.storage/storageaccounts')
                        if (sub_of(sa['id']), rg_of(sa['id'])) in server_rgs] if server_rgs else []
        self.server_ids = set(low(vm['id']) for vm in self.servers)
        self.node_ids = set(low(n['id']) for n, _, _ in self.nodes)
        self.locker_ids = set(low(sa['id']) for sa in self.lockers)
        self.subscriptions = set(sub_of(r['id']) for r in self.servers + [n for n, _, _ in self.nodes])
        self.regions = set((sub_of(r['id']), low(r.get('location'))) for r in self.servers + [n for n, _, _ in self.nodes])
        self.regions.discard((None, ''))

    def covers(self, resource_id):
        """Resource covered by a dedicated CycleCloud check (servers, nodes, lockers)."""
        rid = low(resource_id)
        return rid in self.server_ids or rid in self.node_ids or rid in self.locker_ids


def cyclecloud(inv):
    if 'cyclecloud' not in inv._cache:
        inv._cache['cyclecloud'] = (True, CycleCloud(inv))
    return inv._cache['cyclecloud'][1]


def _managed_elsewhere(r):
    """Compute managed by another service (AKS, Databricks, CycleCloud...) - configured there, not here."""
    tags = _tags(r)
    if any(t in tags for t in CC_TAGS):
        return True
    if any(k.startswith('aks-managed') for k in tags) or 'databricks-instance-name' in tags:
        return True
    rg = rg_of(r.get('id')) or ''
    return rg.startswith('mc_') or rg.startswith('databricks-rg')


def _ade_vms(inv):
    out = set()
    for ext in inv.resources('microsoft.compute/virtualmachines/extensions'):
        if low(p(ext, 'type')) in ('azurediskencryption', 'azurediskencryptionforlinux'):
            out.add(low(ext['id'].rsplit('/extensions/', 1)[0]))
    return out


@check(id='azure-cspm-compute-001', service='Compute', rating=2,
       title='VM disks and cache are not encrypted at host',
       description='Encryption at host is not enabled on the VM or scale set, and Azure Disk Encryption is not installed.',
       rationale='Server-side encryption covers managed disks at rest, but temporary disks and disk caches on the host are only encrypted with encryption at host.',
       remediation='Register the EncryptionAtHost feature and enable it: deallocate the VM, then az vm update -n <vm> -g <rg> --set securityProfile.encryptionAtHost=true',
       references=['https://learn.microsoft.com/azure/virtual-machines/disk-encryption-overview', BASELINE],
       mcsb=['DP-4'])
def encryption_at_host(inv):
    try:
        ade = _ade_vms(inv)
    except NotEvaluated:
        ade = set()
    for vm in inv.resources(VM):
        if (_managed_elsewhere(vm) or is_cc_server(vm) or is_true(p(vm, 'securityProfile.encryptionAtHost'))
                or low(vm['id']) in ade):
            continue
        yield Finding(vm['id'], "%s does not use encryption at host" % label(vm))
    for ss in inv.resources(VMSS):
        if _managed_elsewhere(ss) or is_true(p(ss, 'virtualMachineProfile.securityProfile.encryptionAtHost')):
            continue
        yield Finding(ss['id'], "Scale set %s does not use encryption at host" % label(ss))


@check(id='azure-cspm-compute-002', service='Compute', rating=2,
       title='VM uses unmanaged disks',
       description='The VM OS or data disks are page blob VHDs in a storage account rather than managed disks.',
       rationale='Unmanaged disks depend on storage account keys and network settings for protection and miss managed disk features. Unmanaged disks are retired.',
       remediation='Convert the VM to managed disks: az vm convert -n <vm> -g <rg>',
       references=['https://learn.microsoft.com/azure/virtual-machines/unmanaged-disks-deprecation', BASELINE],
       mcsb=['DP-4'])
def unmanaged_disks(inv):
    for vm in inv.resources(VM):
        disks = [p(vm, 'storageProfile.osDisk')] + list(p(vm, 'storageProfile.dataDisks') or [])
        if any(d and g(d, 'vhd.uri') for d in disks):
            yield Finding(vm['id'], "%s has unmanaged (VHD) disks" % label(vm))


@check(id='azure-cspm-compute-003', service='Compute', rating=1,
       title='VM does not use Trusted Launch',
       description='The VM or scale set security type is Standard rather than Trusted Launch or Confidential VM.',
       rationale='Trusted Launch adds Secure Boot, a virtual TPM and boot integrity monitoring that protect against boot kits and rootkits.',
       remediation='Use Trusted Launch for new VMs; existing Gen2 VMs can be upgraded to Trusted Launch.',
       references=['https://learn.microsoft.com/azure/virtual-machines/trusted-launch', BASELINE],
       mcsb=['PV-3'])
def trusted_launch(inv):
    for vm in inv.resources(VM):
        if _managed_elsewhere(vm):
            continue
        st = low(p(vm, 'securityProfile.securityType'))
        if st not in ('trustedlaunch', 'confidentialvm'):
            yield Finding(vm['id'], "%s security type is %s" % (label(vm), p(vm, 'securityProfile.securityType') or 'Standard'))


@check(id='azure-cspm-compute-004', service='Compute', rating=2,
       title='Secure Boot or vTPM disabled on a Trusted Launch VM',
       description='The VM uses Trusted Launch but Secure Boot or the virtual TPM is turned off.',
       rationale='Without Secure Boot and vTPM, Trusted Launch cannot verify boot integrity.',
       remediation='Enable Secure Boot and vTPM: az vm update -n <vm> -g <rg> --enable-secure-boot true --enable-vtpm true',
       references=['https://learn.microsoft.com/azure/virtual-machines/trusted-launch', BASELINE],
       mcsb=['PV-3'])
def secure_boot(inv):
    for vm in inv.resources(VM):
        if low(p(vm, 'securityProfile.securityType')) != 'trustedlaunch':
            continue
        sb, vtpm = p(vm, 'securityProfile.uefiSettings.secureBootEnabled'), p(vm, 'securityProfile.uefiSettings.vTpmEnabled')
        if not is_true(sb) or not is_true(vtpm):
            yield Finding(vm['id'], "%s: secureBootEnabled=%s, vTpmEnabled=%s" % (label(vm), sb, vtpm))


@check(id='azure-cspm-compute-005', service='Compute', rating=3,
       title='Linux VM allows password authentication',
       description='SSH password authentication is enabled on the Linux VM or scale set.',
       rationale='Passwords can be guessed or reused; SSH keys or Microsoft Entra login are much harder to attack.',
       remediation='Use SSH keys (or Entra ID login) and disable password authentication in the VM configuration.',
       references=['https://learn.microsoft.com/azure/virtual-machines/linux/create-ssh-keys-detailed', BASELINE],
       mcsb=['IM-6'])
def linux_password(inv):
    for vm in inv.resources(VM):
        lc = p(vm, 'osProfile.linuxConfiguration')
        if lc and lc.get('disablePasswordAuthentication') is False and not _managed_elsewhere(vm):
            yield Finding(vm['id'], "%s allows SSH password authentication" % label(vm))
    for ss in inv.resources(VMSS):
        lc = p(ss, 'virtualMachineProfile.osProfile.linuxConfiguration')
        if lc and lc.get('disablePasswordAuthentication') is False and not _managed_elsewhere(ss):
            yield Finding(ss['id'], "Scale set %s allows SSH password authentication" % label(ss))


@check(id='azure-cspm-compute-006', service='Compute', rating=2,
       title='VM is not backed up',
       description='The VM is not protected by Azure Backup in any Recovery Services vault.',
       rationale='Without backups, ransomware, accidental deletion or corruption can cause permanent data loss.',
       remediation='Enable Azure Backup for the VM with a policy that matches its recovery objectives, or tag it as intentionally excluded.',
       references=['https://learn.microsoft.com/azure/backup/backup-azure-vms-introduction'],
       mcsb=['BR-1'])
def vm_backup(inv):
    protected = set()
    for item in inv.resources('microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems',
                              table='recoveryservicesresources'):
        src = p(item, 'sourceResourceId') or p(item, 'dataSourceInfo.resourceID')
        if src:
            protected.add(low(src))
    for vm in inv.resources(VM):
        if _managed_elsewhere(vm) or low(vm['id']) in protected:
            continue
        yield Finding(vm['id'], "%s is not protected by Azure Backup" % label(vm))


@check(id='azure-cspm-compute-007', service='Compute', rating=1,
       title='Managed disk can be exported from any network',
       description='The managed disk allows SAS export / import from any network (networkAccessPolicy AllowAll) and public network access is not disabled.',
       rationale='Anyone who obtains a disk SAS URL can download the full disk contents from anywhere.',
       remediation='Set networkAccessPolicy to DenyAll (or AllowPrivate with a disk access resource) and disable public network access on the disk.',
       references=['https://learn.microsoft.com/azure/virtual-machines/disks-enable-private-links-for-import-export-portal'],
       mcsb=['NS-2'])
def disk_export(inv):
    for d in inv.resources('microsoft.compute/disks'):
        nap = p(d, 'networkAccessPolicy') or 'AllowAll'
        if low(nap) == 'allowall' and low(p(d, 'publicNetworkAccess')) != 'disabled':
            yield Finding(d['id'], "%s: networkAccessPolicy=%s" % (label(d), nap))


@check(id='azure-cspm-compute-008', service='Compute', rating=1,
       title='Scale set automatic OS image upgrades are disabled',
       description='A VM scale set based on a marketplace image does not have automatic OS image upgrades enabled.',
       rationale='Automatic OS upgrades roll out patched images safely; without them instances keep running outdated, vulnerable images.',
       remediation='Enable automatic OS image upgrades with an application health probe or extension on the scale set.',
       references=['https://learn.microsoft.com/azure/virtual-machine-scale-sets/virtual-machine-scale-sets-automatic-upgrade'],
       mcsb=['PV-6'])
def vmss_auto_upgrade(inv):
    for ss in inv.resources(VMSS):
        if _managed_elsewhere(ss):
            continue
        if not p(ss, 'virtualMachineProfile.storageProfile.imageReference.publisher'):
            continue  # custom image: upgrades are driven by image publishing
        if not is_true(p(ss, 'upgradePolicy.automaticOSUpgradePolicy.enableAutomaticOSUpgrade')):
            yield Finding(ss['id'], "Scale set %s does not use automatic OS image upgrades" % label(ss))
