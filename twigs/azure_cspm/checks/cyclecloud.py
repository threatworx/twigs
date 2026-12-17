"""Azure CycleCloud checks.

These run only where CycleCloud is found (see compute.CycleCloud):
  * CycleCloud server - VM created from the 'azurecyclecloud' marketplace image
  * cluster nodes     - VMs / scale sets tagged 'CycleCloudCluster' (8.2+) or 'ClusterId' (older releases)
  * locker storage    - storage accounts in the CycleCloud server's resource group

The generic compute, network, storage and cost checks skip what is reported here, so a
CycleCloud resource gets one issue per problem.
"""
from ..core import check, Finding, NotEvaluated, p, g, low, is_true, label, rg_of, sub_of, name_of
from .compute import cyclecloud
from .cost import BUDGETS, USAGES, EXPENSIVE_FAMILY_RE, MIN_UNUSED_VCPUS, MAX_USED_PCT, budget_notifies
from .governance import PRIVILEGED, _assignments, _role_guid, _scope, _applies_to_sub
from .network import _net

DOCS = 'https://learn.microsoft.com/azure/cyclecloud/'
IDENTITY_DOC = 'https://learn.microsoft.com/azure/cyclecloud/how-to/managed-identities'
NETWORK_DOC = 'https://learn.microsoft.com/azure/cyclecloud/concepts/network-security'
STORAGE_DOC = 'https://learn.microsoft.com/azure/cyclecloud/how-to/storage-blobs'
SERVER_PORTS = {22: 'SSH', 80: 'HTTP', 443: 'HTTPS', 8080: 'web UI', 8443: 'web UI (TLS)', 3389: 'RDP'}
NODE_PORTS = {22: 'SSH', 3389: 'RDP', 6817: 'slurmctld', 6818: 'slurmd', 6819: 'slurmdbd'}
SERVICE = 'Azure CycleCloud'
RG_BUDGETS = '/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Consumption/budgets?api-version=2023-05-01'


def _ports_text(ports, names):
    return ', '.join('%d (%s)' % (x, names[x]) for x in ports)


def _node_label(node, cluster, is_vmss):
    return "Cluster %s node %s %s" % (cluster, 'scale set' if is_vmss else 'VM', label(node))


# --------------------------------------------------------------------------
# exposure: public IPs and ports open to the Internet through NIC and subnet NSGs
# --------------------------------------------------------------------------
def _vm_exposure(net, vm, ports):
    has_pip, found = False, set()
    vid = low(vm['id'])
    for nic in net.nics:
        if low(g(nic, 'properties.virtualMachine.id')) != vid:
            continue
        nic_nsg = g(nic, 'properties.networkSecurityGroup.id')
        for ipc in p(nic, 'ipConfigurations') or []:
            pip_id = g(ipc, 'properties.publicIPAddress.id')
            if not pip_id:
                continue
            has_pip = True
            basic = low(g(net.pips.get(low(pip_id)) or {}, 'sku.name')) == 'basic'
            found.update(net.open_ports([nic_nsg], g(ipc, 'properties.subnet.id'), ports, basic))
    return has_pip, sorted(found)


def _vmss_exposure(net, vmss, ports):
    has_pip, found = False, set()
    for nicc in p(vmss, 'virtualMachineProfile.networkProfile.networkInterfaceConfigurations') or []:
        nic_nsg = g(nicc, 'properties.networkSecurityGroup.id')
        for ipc in g(nicc, 'properties.ipConfigurations') or []:
            pipc = g(ipc, 'properties.publicIPAddressConfiguration')
            if not pipc:
                continue
            has_pip = True
            basic = low(g(pipc, 'sku.name')) == 'basic'
            found.update(net.open_ports([nic_nsg], g(ipc, 'properties.subnet.id'), ports, basic))
    return has_pip, sorted(found)


def _exposure(inv, res, is_vmss, ports):
    return (_vmss_exposure if is_vmss else _vm_exposure)(_net(inv), res, list(ports))


# --------------------------------------------------------------------------
# identity: managed identities holding privileged roles over the whole subscription
# --------------------------------------------------------------------------
def _principals(res):
    out = []
    if g(res, 'identity.principalId'):
        out.append(('system-assigned', low(g(res, 'identity.principalId'))))
    for uid, v in (g(res, 'identity.userAssignedIdentities') or {}).items():
        if isinstance(v, dict) and v.get('principalId'):
            out.append((name_of(uid), low(v['principalId'])))
    return out


def _broad_roles(inv, res):
    """[(identity, role name, scope)] for privileged roles that cover the resource's whole subscription."""
    principals = _principals(res)
    if not principals:
        return []
    sub = sub_of(res['id'])
    out = []
    for a in _assignments(inv):
        role = PRIVILEGED.get(_role_guid(a))
        if not role:
            continue
        pid = low(p(a, 'principalId'))
        for ident, principal in principals:
            if pid == principal and _applies_to_sub(inv, _scope(a), sub):
                out.append((ident, role, p(a, 'scope') or '/'))
    return out


# --------------------------------------------------------------------------
# CycleCloud server
# --------------------------------------------------------------------------
@check(id='azure-cspm-cyclecloud-001', service=SERVICE, rating=4,
       title='CycleCloud server identity has a privileged role over the whole subscription',
       description='A managed identity of the CycleCloud server VM holds Owner, Contributor, User Access Administrator or Role Based Access Control Administrator at subscription, management group or root scope.',
       rationale='Anyone who gains control of the CycleCloud server (web UI, SSH, or a vulnerable cluster template) can use its identity to change or delete every resource in the subscription, or grant themselves access.',
       remediation='Create a custom role with only the permissions CycleCloud needs, assign it to the identity on the resource groups CycleCloud uses, then remove the broad assignment.',
       references=[IDENTITY_DOC, 'https://learn.microsoft.com/azure/role-based-access-control/best-practices'],
       mcsb=['PA-7', 'IM-3'])
def server_broad_identity(inv):
    for vm in cyclecloud(inv).servers:
        for ident, role, scope in _broad_roles(inv, vm):
            yield Finding(vm['id'], "CycleCloud server %s: managed identity %s holds %s at scope %s" % (label(vm), ident, role, scope))


@check(id='azure-cspm-cyclecloud-002', service=SERVICE, rating=3,
       title='CycleCloud server has no managed identity',
       description='The CycleCloud server VM has neither a system-assigned nor a user-assigned managed identity.',
       rationale='Without a managed identity CycleCloud has to be configured with a service principal secret, which is stored on the server, can leak and has to be rotated by hand.',
       remediation='Enable a managed identity on the server VM, grant it a least-privilege custom role, switch the CycleCloud subscription settings to use the managed identity and delete the old service principal secret.',
       references=[IDENTITY_DOC],
       mcsb=['IM-3'])
def server_no_identity(inv):
    for vm in cyclecloud(inv).servers:
        if not _principals(vm):
            yield Finding(vm['id'], "CycleCloud server %s has no managed identity" % label(vm))


@check(id='azure-cspm-cyclecloud-003', service=SERVICE, rating=3,
       title='CycleCloud server has a public IP address',
       description='A public IP address is attached to a network interface of the CycleCloud server VM.',
       rationale='The CycleCloud server controls the clusters and holds credentials for them. A public address makes its web UI and SSH a target from anywhere, and one NSG mistake exposes them.',
       remediation='Remove the public IP and reach the server through Azure Bastion, a jump host, VPN or ExpressRoute.',
       references=[NETWORK_DOC, 'https://learn.microsoft.com/azure/bastion/bastion-overview'],
       mcsb=['NS-1', 'NS-2'])
def server_public_ip(inv):
    for vm in cyclecloud(inv).servers:
        if _exposure(inv, vm, False, ())[0]:
            yield Finding(vm['id'], "CycleCloud server %s has a public IP address" % label(vm))


@check(id='azure-cspm-cyclecloud-004', service=SERVICE, rating=5,
       title='CycleCloud server management ports reachable from the Internet',
       description='The effective NIC and subnet NSG rules let any Internet source reach the CycleCloud server on SSH, RDP or web UI ports (%s).' % ', '.join(str(x) for x in sorted(SERVER_PORTS)),
       rationale='An Internet-facing CycleCloud web UI or SSH can be brute-forced or exploited; whoever gets in controls every cluster and the server\'s Azure identity.',
       remediation='Restrict the NSG rules to known administrative source ranges, or remove the public IP and use Azure Bastion or a VPN. Enable Microsoft Entra ID sign-in for the web UI.',
       references=[NETWORK_DOC],
       mcsb=['NS-1', 'NS-2'])
def server_ports_open(inv):
    for vm in cyclecloud(inv).servers:
        ports = _exposure(inv, vm, False, SERVER_PORTS)[1]
        if ports:
            yield Finding(vm['id'], "CycleCloud server %s: Internet can reach %s" % (label(vm), _ports_text(ports, SERVER_PORTS)))


# --------------------------------------------------------------------------
# cluster nodes
# --------------------------------------------------------------------------
@check(id='azure-cspm-cyclecloud-005', service=SERVICE, rating=3,
       title='CycleCloud cluster node has a public IP address',
       description='A CycleCloud cluster node VM, or a node array scale set, has public IP addresses.',
       rationale='HPC nodes run shared software stacks and schedulers that are not hardened for the Internet. Public addresses also allow data to leave without passing a central egress point.',
       remediation='Set AssociatePublicIpAddress = false for the node or node array in the cluster template, use IsReturnProxy where needed, and reach nodes through Azure Bastion or a jump host.',
       references=[NETWORK_DOC],
       mcsb=['NS-1', 'NS-2'])
def node_public_ip(inv):
    for node, cluster, is_vmss in cyclecloud(inv).nodes:
        if _exposure(inv, node, is_vmss, ())[0]:
            yield Finding(node['id'], "%s has a public IP address" % _node_label(node, cluster, is_vmss))


@check(id='azure-cspm-cyclecloud-006', service=SERVICE, rating=5,
       title='CycleCloud cluster node reachable from the Internet',
       description='The effective NSG rules let any Internet source reach a cluster node with a public IP on SSH, RDP or Slurm ports (%s).' % ', '.join(str(x) for x in sorted(NODE_PORTS)),
       rationale='Exposed SSH is brute-forced continuously, and the Slurm daemons trust the cluster network: reaching them from the Internet can allow jobs to be submitted or the scheduler to be attacked.',
       remediation='Remove the public IP from the node, or restrict the NIC and subnet NSG inbound rules to trusted administrative ranges.',
       references=[NETWORK_DOC],
       mcsb=['NS-1', 'NS-2'])
def node_ports_open(inv):
    for node, cluster, is_vmss in cyclecloud(inv).nodes:
        ports = _exposure(inv, node, is_vmss, NODE_PORTS)[1]
        if ports:
            yield Finding(node['id'], "%s: Internet can reach %s" % (_node_label(node, cluster, is_vmss), _ports_text(ports, NODE_PORTS)))


@check(id='azure-cspm-cyclecloud-007', service=SERVICE, rating=4,
       title='CycleCloud cluster node identity has a privileged role over the whole subscription',
       description='A managed identity attached to a cluster node holds Owner, Contributor, User Access Administrator or Role Based Access Control Administrator at subscription, management group or root scope.',
       rationale='Every user who can run a job on the cluster can get a token for the node identity, so a broad role turns any cluster user into a subscription administrator.',
       remediation='Give node identities only the data-plane roles they need (for example Storage Blob Data Reader on specific containers) at the narrowest scope, and remove subscription-wide privileged assignments.',
       references=[IDENTITY_DOC, 'https://learn.microsoft.com/azure/role-based-access-control/best-practices'],
       mcsb=['PA-7', 'IM-3'])
def node_broad_identity(inv):
    for node, cluster, is_vmss in cyclecloud(inv).nodes:
        for ident, role, scope in _broad_roles(inv, node):
            yield Finding(node['id'], "%s: managed identity %s holds %s at scope %s"
                          % (_node_label(node, cluster, is_vmss), ident, role, scope))


# --------------------------------------------------------------------------
# locker storage accounts
# --------------------------------------------------------------------------
def _locker_label(sa):
    return "Storage account %s (CycleCloud server resource group)" % label(sa)


@check(id='azure-cspm-cyclecloud-008', service=SERVICE, rating=4,
       title='CycleCloud locker storage account permits anonymous blob access',
       description='A storage account in the CycleCloud server\'s resource group (normally the CycleCloud locker) does not block anonymous blob access.',
       rationale='The locker holds cluster projects, configuration scripts and sometimes credentials that every node downloads at boot. A public container exposes them and lets an attacker learn how the cluster is built.',
       remediation='az storage account update -n <account> -g <rg> --allow-blob-public-access false',
       references=[STORAGE_DOC, 'https://learn.microsoft.com/azure/storage/blobs/anonymous-read-access-prevent'],
       mcsb=['DP-2', 'NS-2'])
def locker_anonymous(inv):
    for sa in cyclecloud(inv).lockers:
        if p(sa, 'allowBlobPublicAccess') is not False:
            yield Finding(sa['id'], "%s has allowBlobPublicAccess=%s" % (_locker_label(sa), p(sa, 'allowBlobPublicAccess', 'not set (allowed)')))


@check(id='azure-cspm-cyclecloud-009', service=SERVICE, rating=3,
       title='CycleCloud locker storage account is reachable from all networks',
       description='A storage account in the CycleCloud server\'s resource group allows public network access with a firewall default action of Allow.',
       rationale='Only the CycleCloud server and the cluster subnets need the locker. Leaving it open lets anyone with a leaked key or SAS read or change the files every node runs at boot.',
       remediation='Set the firewall default action to Deny and allow only the CycleCloud and cluster subnets (service or private endpoints).',
       references=[STORAGE_DOC, 'https://learn.microsoft.com/azure/storage/common/storage-network-security'],
       mcsb=['NS-2'])
def locker_network(inv):
    for sa in cyclecloud(inv).lockers:
        public = low(p(sa, 'publicNetworkAccess') or 'Enabled') != 'disabled'
        action = low(p(sa, 'networkAcls.defaultAction') or 'Allow')
        if public and action == 'allow':
            yield Finding(sa['id'], "%s: publicNetworkAccess=%s, networkAcls.defaultAction=%s"
                          % (_locker_label(sa), p(sa, 'publicNetworkAccess') or 'not set (Enabled)', p(sa, 'networkAcls.defaultAction') or 'Allow'))


@check(id='azure-cspm-cyclecloud-010', service=SERVICE, rating=2,
       title='CycleCloud locker storage account allows shared key authorization',
       description='A storage account in the CycleCloud server\'s resource group accepts requests signed with the account keys.',
       rationale='Account keys give full access to the locker, are not tied to an identity and are easy to copy off the server.',
       remediation='Configure CycleCloud to reach the locker with its managed identity (check your CycleCloud release supports it), then: az storage account update -n <account> -g <rg> --allow-shared-key-access false',
       references=[STORAGE_DOC, 'https://learn.microsoft.com/azure/storage/common/shared-key-authorization-prevent'],
       mcsb=['IM-1'])
def locker_shared_key(inv):
    for sa in cyclecloud(inv).lockers:
        if p(sa, 'allowSharedKeyAccess') is not False:
            yield Finding(sa['id'], "%s has allowSharedKeyAccess=%s" % (_locker_label(sa), p(sa, 'allowSharedKeyAccess', 'not set (allowed)')))


@check(id='azure-cspm-cyclecloud-011', service=SERVICE, rating=2,
       title='CycleCloud VM does not use encryption at host',
       description='The CycleCloud server, a cluster node VM or a node array scale set does not have encryption at host enabled.',
       rationale='HPC scratch data often lands on temporary disks and disk caches, which are only encrypted at rest with encryption at host.',
       remediation='Register the EncryptionAtHost feature on the subscription and set EncryptionAtHost = true on the node or node array in the cluster template (for the server, enable it while the VM is deallocated).',
       references=['https://learn.microsoft.com/azure/virtual-machines/disk-encryption-overview', DOCS],
       mcsb=['DP-4'])
def encryption_at_host(inv):
    cc = cyclecloud(inv)
    for vm in cc.servers:
        if not is_true(p(vm, 'securityProfile.encryptionAtHost')):
            yield Finding(vm['id'], "CycleCloud server %s does not use encryption at host" % label(vm))
    for node, cluster, is_vmss in cc.nodes:
        path = 'virtualMachineProfile.securityProfile.encryptionAtHost' if is_vmss else 'securityProfile.encryptionAtHost'
        if not is_true(p(node, path)):
            yield Finding(node['id'], "%s does not use encryption at host" % _node_label(node, cluster, is_vmss))


@check(id='azure-cspm-cyclecloud-012', service=SERVICE, rating=3,
       title='CycleCloud locker storage account permits insecure transport',
       description='A storage account in the CycleCloud server\'s resource group accepts plain HTTP or TLS versions older than 1.2.',
       rationale='Cluster configuration and credentials pulled from the locker can be read or changed on the network path.',
       remediation='az storage account update -n <account> -g <rg> --https-only true --min-tls-version TLS1_2',
       references=[STORAGE_DOC, 'https://learn.microsoft.com/azure/storage/common/transport-layer-security-configure-minimum-version'],
       mcsb=['DP-3'])
def locker_transport(inv):
    for sa in cyclecloud(inv).lockers:
        tls = p(sa, 'minimumTlsVersion') or 'TLS1_0'
        if p(sa, 'supportsHttpsTrafficOnly') is False or tls in ('TLS1_0', 'TLS1_1'):
            yield Finding(sa['id'], "%s: supportsHttpsTrafficOnly=%s, minimumTlsVersion=%s"
                          % (_locker_label(sa), p(sa, 'supportsHttpsTrafficOnly', 'not set'), tls))


# --------------------------------------------------------------------------
# cost guardrails
# --------------------------------------------------------------------------
def _has_alerting_budget(inv, path, rg_scope):
    """An enabled, notifying budget at exactly this scope (subscription lists also return resource group budgets)."""
    return any(budget_notifies(b) for b in inv.get_list(path)
               if rg_scope or '/resourcegroups/' not in low(b.get('id')))


@check(id='azure-cspm-cyclecloud-013', service=SERVICE, rating=3,
       title='CycleCloud cluster resource group has no cost budget with alerting',
       description='A resource group running CycleCloud cluster nodes (or the CycleCloud server, when clusters are scaled to zero) has no Cost Management budget with an enabled notification, and neither does its subscription.',
       rationale='Autoscaling HPC and GPU clusters can run up very large bills in days from a stuck job, a runaway autoscale or a compromised account. A budget alert is the basic early warning.',
       remediation='Create a monthly budget with notifications at the subscription or cluster resource group scope (Cost Management > Budgets, or az consumption budget create ... --resource-group <rg>). Also set MaxCoreCount on autoscaling node arrays.',
       references=['https://learn.microsoft.com/azure/cost-management-billing/costs/tutorial-acm-create-budgets', DOCS],
       mcsb=['GS-2'])
def cluster_budgets(inv):
    cc = cyclecloud(inv)
    by_sub = {}   # sub -> {rg: clusters}
    for node, cluster, _ in cc.nodes:
        by_sub.setdefault(sub_of(node['id']), {}).setdefault(rg_of(node['id']), set()).add(cluster)
    for vm in cc.servers:   # subscriptions whose clusters are scaled to zero: check the server resource group
        if sub_of(vm['id']) not in by_sub:
            by_sub.setdefault(sub_of(vm['id']), {}).setdefault(rg_of(vm['id']), set())
    for sub in sorted(s for s in by_sub if s):
        try:
            if _has_alerting_budget(inv, BUDGETS.format(sub=sub), False):
                continue
        except NotEvaluated as e:
            inv.skip("budgets of subscription %s: %s" % (inv.sub_name(sub), str(e)))
            continue
        for rg in sorted(by_sub[sub]):
            try:
                if _has_alerting_budget(inv, RG_BUDGETS.format(sub=sub, rg=rg), True):
                    continue
            except NotEvaluated as e:
                inv.skip("budgets of resource group %s: %s" % (rg, str(e)))
                continue
            clusters = ', '.join(sorted(c for c in by_sub[sub][rg] if c)) or 'CycleCloud server only'
            yield Finding('/subscriptions/%s/resourceGroups/%s' % (sub, rg),
                          "Resource group %s (clusters: %s) has no budget with alerting, and neither does subscription %s"
                          % (rg, clusters, inv.sub_name(sub)))


@check(id='azure-cspm-cyclecloud-014', service=SERVICE, rating=2,
       title='HPC / GPU vCPU quota far exceeds usage in a CycleCloud region',
       description='In a region where CycleCloud runs, the vCPU quota for an HPC (H, HB, HC, HX) or GPU (NC, ND, NV, NG) family is far above current use (at least %d unused vCPUs and less than %d%% in use).' % (MIN_UNUSED_VCPUS, MAX_USED_PCT),
       rationale='Quota is the hard ceiling on how many of these expensive VMs CycleCloud autoscaling, a runaway job or an attacker using the CycleCloud identity can start.',
       remediation='Compare the quota with peak usage and request a decrease for families you do not need (Quotas > Compute in the portal). Set MaxCoreCount on autoscaling node arrays so quota is not the only limit.',
       references=['https://learn.microsoft.com/azure/quotas/per-vm-quota-requests', DOCS],
       mcsb=['GS-2'])
def quota_headroom(inv):
    for sub, loc in sorted(r for r in cyclecloud(inv).regions if r[0] and r[1]):
        try:
            usages = inv.get_list(USAGES.format(sub=sub, loc=loc))
        except NotEvaluated as e:
            inv.skip("%s / %s: %s" % (inv.sub_name(sub), loc, str(e)))
            continue
        for u in usages:
            fam = (u.get('name') or {}).get('value') or ''
            if not EXPENSIVE_FAMILY_RE.match(fam):
                continue
            limit, used = int(u.get('limit') or 0), int(u.get('currentValue') or 0)
            if limit > 0 and limit - used >= MIN_UNUSED_VCPUS and used * 100.0 / limit < MAX_USED_PCT:
                yield Finding('/subscriptions/%s/providers/Microsoft.Compute/locations/%s/usages/%s' % (sub, loc, fam),
                              "Subscription %s, CycleCloud region %s: %s quota %d vCPUs, %d in use"
                              % (inv.sub_name(sub), loc, (u.get('name') or {}).get('localizedValue') or fam, limit, used))
