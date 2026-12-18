"""AKS and Azure Container Registry checks."""
from ..core import check, Finding, NotEvaluated, p, low, is_true, label, version_tuple

AKS = 'microsoft.containerservice/managedclusters'
ACR = 'microsoft.containerregistry/registries'
AKS_BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/azure-kubernetes-service-aks-security-baseline'
ACR_BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/container-registry-security-baseline'
VERSIONS = '/subscriptions/{sub}/providers/Microsoft.ContainerService/locations/{loc}/kubernetesVersions?api-version=2024-02-01'


def _clusters(inv):
    return inv.resources(AKS)


@check(id='azure-cspm-aks-001', service='AKS', rating=3,
       title='AKS API server is publicly reachable from any address',
       description='The cluster is not private and has no authorized IP ranges for the API server.',
       rationale='An Internet-reachable API server is exposed to credential attacks and Kubernetes vulnerabilities from anywhere.',
       remediation='Use a private cluster or API server VNet integration, or set authorized IP ranges: az aks update -n <cluster> -g <rg> --api-server-authorized-ip-ranges <cidrs>',
       references=['https://learn.microsoft.com/azure/aks/api-server-authorized-ip-ranges', AKS_BASELINE],
       mcsb=['NS-2'])
def api_server(inv):
    for c in _clusters(inv):
        if is_true(p(c, 'apiServerAccessProfile.enablePrivateCluster')) or p(c, 'apiServerAccessProfile.authorizedIPRanges'):
            continue
        yield Finding(c['id'], "%s API server is public without authorized IP ranges" % label(c))


@check(id='azure-cspm-aks-002', service='AKS', rating=2,
       title='AKS cluster is not integrated with Microsoft Entra ID',
       description='Microsoft Entra ID integration is not configured for cluster authentication.',
       rationale='Without Entra ID, users authenticate with shared certificates in kubeconfig files that cannot be revoked individually or protected by MFA.',
       remediation='Enable AKS-managed Microsoft Entra integration: az aks update -n <cluster> -g <rg> --enable-aad --aad-admin-group-object-ids <group>',
       references=['https://learn.microsoft.com/azure/aks/enable-authentication-microsoft-entra-id', AKS_BASELINE],
       mcsb=['IM-1'])
def entra(inv):
    for c in _clusters(inv):
        if not p(c, 'aadProfile'):
            yield Finding(c['id'], "%s is not integrated with Microsoft Entra ID" % label(c))


@check(id='azure-cspm-aks-003', service='AKS', rating=4,
       title='AKS Kubernetes RBAC is disabled',
       description='Kubernetes role-based access control is disabled on the cluster.',
       rationale='Without RBAC every authenticated user and service account has full control of the cluster.',
       remediation='Kubernetes RBAC can only be set at creation: re-create the cluster with RBAC enabled.',
       references=['https://learn.microsoft.com/azure/aks/concepts-identity', AKS_BASELINE],
       mcsb=['PA-7'])
def rbac(inv):
    for c in _clusters(inv):
        if p(c, 'enableRBAC') is False:
            yield Finding(c['id'], "%s has Kubernetes RBAC disabled" % label(c))


@check(id='azure-cspm-aks-004', service='AKS', rating=2,
       title='AKS local accounts are enabled',
       description='The cluster local admin account (certificate based) is not disabled.',
       rationale='Anyone who can fetch the admin kubeconfig gets cluster-admin, bypassing Entra ID, MFA and audit of who acted.',
       remediation='az aks update -n <cluster> -g <rg> --disable-local-accounts (requires Entra integration).',
       references=['https://learn.microsoft.com/azure/aks/manage-local-accounts-managed-azure-ad', AKS_BASELINE],
       mcsb=['IM-1'])
def local_accounts(inv):
    for c in _clusters(inv):
        if not is_true(p(c, 'disableLocalAccounts')):
            yield Finding(c['id'], "%s has local accounts enabled" % label(c))


@check(id='azure-cspm-aks-005', service='AKS', rating=2,
       title='AKS cluster has no network policy engine',
       description='No network policy engine (Azure, Calico or Cilium) is configured.',
       rationale='Without network policies every pod can talk to every other pod, so one compromised workload can reach all others.',
       remediation='Enable a network policy engine (e.g. az aks update --network-policy cilium/azure/calico) and define policies.',
       references=['https://learn.microsoft.com/azure/aks/use-network-policies', AKS_BASELINE],
       mcsb=['NS-1'])
def network_policy(inv):
    for c in _clusters(inv):
        if low(p(c, 'networkProfile.networkPolicy')) in ('', 'none'):
            yield Finding(c['id'], "%s has no network policy engine" % label(c))


@check(id='azure-cspm-aks-006', service='AKS', rating=2,
       title='AKS automatic upgrades are not configured',
       description='The cluster auto-upgrade channel is "none".',
       rationale='Clusters that are not upgraded fall behind on security patches and out of support.',
       remediation='Set an auto-upgrade channel (patch or stable) and a node OS upgrade channel, with a planned maintenance window.',
       references=['https://learn.microsoft.com/azure/aks/auto-upgrade-cluster', AKS_BASELINE],
       mcsb=['PV-6'])
def auto_upgrade(inv):
    for c in _clusters(inv):
        if low(p(c, 'autoUpgradeProfile.upgradeChannel')) in ('', 'none'):
            yield Finding(c['id'], "%s has no auto-upgrade channel" % label(c))


@check(id='azure-cspm-aks-007', service='AKS', rating=3,
       title='AKS cluster runs an unsupported Kubernetes version',
       description='The cluster Kubernetes minor version is no longer offered by AKS in its region.',
       rationale='Unsupported versions do not receive security fixes and AKS support.',
       remediation='Upgrade the cluster to a supported version: az aks upgrade -n <cluster> -g <rg> --kubernetes-version <version>',
       references=['https://learn.microsoft.com/azure/aks/supported-kubernetes-versions', AKS_BASELINE],
       mcsb=['PV-6'])
def k8s_version(inv):
    for c in _clusters(inv):
        current = p(c, 'currentKubernetesVersion') or p(c, 'kubernetesVersion')
        if not current:
            continue
        try:
            body = inv.get(VERSIONS.format(sub=c['subscriptionId'], loc=c.get('location')))
        except NotEvaluated as e:
            inv.skip("%s: %s" % (c.get('name'), str(e)))
            continue
        supported = set(version_tuple(v.get('version'))[:2] for v in (body or {}).get('values') or [])
        if supported and version_tuple(current)[:2] not in supported:
            yield Finding(c['id'], "%s runs Kubernetes %s; supported minor versions in %s: %s"
                          % (label(c), current, c.get('location'), ', '.join('%d.%d' % v for v in sorted(supported))))


@check(id='azure-cspm-aks-008', service='AKS', rating=1,
       title='AKS Azure Policy add-on is not enabled',
       description='The Azure Policy add-on for Kubernetes is not enabled on the cluster.',
       rationale='The add-on enforces and reports on pod security and other guardrails inside the cluster.',
       remediation='az aks enable-addons --addons azure-policy -n <cluster> -g <rg>',
       references=['https://learn.microsoft.com/azure/governance/policy/concepts/policy-for-kubernetes', AKS_BASELINE],
       mcsb=['PV-2'])
def policy_addon(inv):
    for c in _clusters(inv):
        addons = dict((low(k), v) for k, v in (p(c, 'addonProfiles') or {}).items())
        if not is_true((addons.get('azurepolicy') or {}).get('enabled')):
            yield Finding(c['id'], "%s does not have the Azure Policy add-on" % label(c))


@check(id='azure-cspm-aks-009', service='AKS', rating=3,
       title='AKS node pool assigns public IPs to nodes',
       description='A node pool gives every node its own public IP address.',
       rationale='Public node IPs expose kubelet, SSH and node ports directly to the Internet.',
       remediation='Re-create the node pool without node public IPs; use a load balancer or ingress for inbound traffic.',
       references=['https://learn.microsoft.com/azure/aks/use-node-public-ips', AKS_BASELINE],
       mcsb=['NS-1'])
def node_public_ip(inv):
    for c in _clusters(inv):
        pools = [ap.get('name') for ap in p(c, 'agentPoolProfiles') or [] if is_true(ap.get('enableNodePublicIP'))]
        if pools:
            yield Finding(c['id'], "%s node pool(s) with public IPs: %s" % (label(c), ', '.join(pools)))


@check(id='azure-cspm-acr-001', service='Container Registry', rating=3,
       title='Container registry admin user is enabled',
       description='The registry admin account (shared username and password) is enabled.',
       rationale='The admin account has full push/pull rights and its password is a shared secret that is not tied to any identity.',
       remediation='Use Microsoft Entra identities or scoped tokens, then: az acr update -n <registry> --admin-enabled false',
       references=['https://learn.microsoft.com/azure/container-registry/container-registry-authentication', ACR_BASELINE],
       mcsb=['IM-1'])
def acr_admin(inv):
    for r in inv.resources(ACR):
        if is_true(p(r, 'adminUserEnabled')):
            yield Finding(r['id'], "%s has the admin user enabled" % label(r))


@check(id='azure-cspm-acr-002', service='Container Registry', rating=2,
       title='Container registry is reachable from all networks',
       description='Public network access is enabled and the registry network rules allow all networks.',
       rationale='Registry credentials or tokens can be used from anywhere to pull images (which often contain secrets) or push malicious images.',
       remediation='Use a Premium registry with private endpoints or firewall rules and set publicNetworkAccess to Disabled.',
       references=['https://learn.microsoft.com/azure/container-registry/container-registry-access-selected-networks', ACR_BASELINE],
       mcsb=['NS-2'])
def acr_network(inv):
    for r in inv.resources(ACR):
        if low(p(r, 'publicNetworkAccess') or 'Enabled') == 'disabled':
            continue
        if low(p(r, 'networkRuleSet.defaultAction') or 'Allow') == 'allow':
            yield Finding(r['id'], "%s accepts connections from all networks" % label(r))


@check(id='azure-cspm-acr-003', service='Container Registry', rating=4,
       title='Container registry allows anonymous pull',
       description='Anonymous (unauthenticated) pull access is enabled on the registry.',
       rationale='Anyone on the Internet can download all images, including any secrets or proprietary code baked into them.',
       remediation='az acr update -n <registry> --anonymous-pull-enabled false',
       references=['https://learn.microsoft.com/azure/container-registry/anonymous-pull-access', ACR_BASELINE],
       mcsb=['DP-2'])
def acr_anonymous(inv):
    for r in inv.resources(ACR):
        if is_true(p(r, 'anonymousPullEnabled')):
            yield Finding(r['id'], "%s allows anonymous pull" % label(r))


@check(id='azure-cspm-aks-010', service='AKS', rating=2,
       title='AKS node operating system is not updated automatically',
       description='The node OS upgrade channel of the cluster is None or Unmanaged, so Azure does not install node security updates.',
       rationale='Cluster nodes are virtual machines with their own operating system vulnerabilities. Upgrading Kubernetes alone does not keep them patched.',
       remediation='az aks update -n <cluster> -g <rg> --node-os-upgrade-channel NodeImage (or SecurityPatch), with a planned maintenance window.',
       references=['https://learn.microsoft.com/azure/aks/auto-upgrade-node-os-image', AKS_BASELINE],
       mcsb=['PV-6'])
def node_os_upgrade(inv):
    for c in _clusters(inv):
        if low(p(c, 'autoUpgradeProfile.upgradeChannel')) == 'node-image':
            continue     # this cluster channel updates the node image itself
        channel = p(c, 'autoUpgradeProfile.nodeOSUpgradeChannel')
        if low(channel) in ('', 'none', 'unmanaged'):
            yield Finding(c['id'], "%s has node OS upgrade channel %s" % (label(c), channel or 'not set'))
