"""Network checks: effective Internet exposure, NSGs, Network Watcher, flow logs, DDoS, WAF, TLS policy."""
import re

from ..core import check, Finding, NotEvaluated, p, g, low, is_true, label, sub_of, name_of

BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/virtual-network-security-baseline'
INTERNET_SOURCES = ('*', '0.0.0.0/0', '0.0.0.0', 'internet', 'any', '::/0')
MGMT_PORTS = {22: 'SSH', 3389: 'RDP'}
RISKY_PORTS = {21: 'FTP', 23: 'Telnet', 135: 'RPC', 139: 'NetBIOS', 445: 'SMB', 1433: 'SQL Server',
               1521: 'Oracle', 2375: 'Docker API', 2376: 'Docker API (TLS)', 3306: 'MySQL', 5432: 'PostgreSQL',
               5601: 'Kibana', 5985: 'WinRM', 5986: 'WinRM (HTTPS)', 6379: 'Redis', 9200: 'Elasticsearch',
               11211: 'Memcached', 27017: 'MongoDB'}
SPECIAL_SUBNETS = ('gatewaysubnet', 'azurefirewallsubnet', 'azurefirewallmanagementsubnet',
                   'routeserversubnet', 'azurebastionsubnet')


# --------------------------------------------------------------------------
# NSG evaluation
# --------------------------------------------------------------------------
def flat_rules(nsg):
    out = []
    for r in p(nsg, 'securityRules') or []:
        rule = dict(r.get('properties') or {})
        rule['name'] = r.get('name')
        out.append(rule)
    return out


def _port_in(port, spec):
    spec = str(spec).strip()
    if spec == '*':
        return True
    if '-' in spec:
        lo, hi = spec.split('-', 1)
        try:
            return int(lo) <= port <= int(hi)
        except ValueError:
            return False
    try:
        return int(spec) == port
    except ValueError:
        return False


def _from_internet(rule):
    srcs = [rule.get('sourceAddressPrefix')] + list(rule.get('sourceAddressPrefixes') or [])
    return any(s is not None and low(s) in INTERNET_SOURCES for s in srcs)


def rule_matches(rule, port):
    if low(rule.get('direction')) != 'inbound':
        return False
    if low(rule.get('protocol') or '*') not in ('*', 'tcp'):
        return False
    if not _from_internet(rule):
        return False
    ports = [rule.get('destinationPortRange')] + list(rule.get('destinationPortRanges') or [])
    return any(x is not None and _port_in(port, x) for x in ports)


def nsg_allows(nsg, port):
    """Does this NSG let Internet traffic reach port? (first matching rule wins, default deny)"""
    for r in sorted(flat_rules(nsg), key=lambda x: x.get('priority', 65000)):
        if rule_matches(r, port):
            return low(r.get('access')) == 'allow'
    return False


class Net(object):
    """Indexes of network resources for one tenant."""
    def __init__(self, inv):
        self.nsgs = dict((low(n['id']), n) for n in inv.resources('microsoft.network/networksecuritygroups'))
        self.pips = dict((low(x['id']), x) for x in inv.resources('microsoft.network/publicipaddresses'))
        self.vnets = inv.resources('microsoft.network/virtualnetworks')
        self.subnets = {}
        self.subnet_vnet = {}
        for vnet in self.vnets:
            for sn in p(vnet, 'subnets') or []:
                self.subnets[low(sn.get('id'))] = sn
                self.subnet_vnet[low(sn.get('id'))] = vnet
        self.nics = inv.resources('microsoft.network/networkinterfaces')

    def subnet_nsg(self, subnet_id):
        sn = self.subnets.get(low(subnet_id))
        ref = g(sn or {}, 'properties.networkSecurityGroup.id')
        return self.nsgs.get(low(ref)) if ref else None

    def open_ports(self, nsg_ids, subnet_id, ports, pip_basic):
        """Ports reachable from the Internet for a public endpoint behind NIC NSG(s) and subnet NSG."""
        nsgs = [self.nsgs.get(low(x)) for x in nsg_ids if x]
        nsgs = [n for n in nsgs if n is not None]
        sn = self.subnet_nsg(subnet_id) if subnet_id else None
        if sn is not None:
            nsgs.append(sn)
        if not nsgs:
            # no NSG: Basic SKU public IPs are open, Standard SKU public IPs are closed by default
            return list(ports) if pip_basic else []
        return [port for port in ports if all(nsg_allows(n, port) for n in nsgs)]

    def exposures(self, inv, ports):
        """[(target_id, target_label, open_ports)] for NICs and VM scale sets with public IPs."""
        out = []
        for nic in self.nics:
            nic_nsg = g(nic, 'properties.networkSecurityGroup.id')
            owner = g(nic, 'properties.virtualMachine.id') or nic['id']
            for ipc in p(nic, 'ipConfigurations') or []:
                pip_id = g(ipc, 'properties.publicIPAddress.id')
                if not pip_id:
                    continue
                pip = self.pips.get(low(pip_id)) or {}
                basic = low(g(pip, 'sku.name')) == 'basic'
                found = self.open_ports([nic_nsg], g(ipc, 'properties.subnet.id'), ports, basic)
                if found:
                    out.append((owner, "%s (public IP %s)" % (name_of(owner), p(pip, 'ipAddress') or name_of(pip_id)), found))
        for vmss in inv.resources('microsoft.compute/virtualmachinescalesets'):
            for nicc in p(vmss, 'virtualMachineProfile.networkProfile.networkInterfaceConfigurations') or []:
                nic_nsg = g(nicc, 'properties.networkSecurityGroup.id')
                for ipc in g(nicc, 'properties.ipConfigurations') or []:
                    pipc = g(ipc, 'properties.publicIPAddressConfiguration')
                    if not pipc:
                        continue
                    basic = low(g(pipc, 'sku.name')) == 'basic'
                    found = self.open_ports([nic_nsg], g(ipc, 'properties.subnet.id'), ports, basic)
                    if found:
                        out.append((vmss['id'], "%s (scale set with instance public IPs)" % vmss.get('name'), found))
        merged = {}
        for target, lbl, found in out:
            entry = merged.setdefault(low(target), [target, lbl, set()])
            entry[2].update(found)
        return [(t, lbl, sorted(f)) for t, lbl, f in merged.values()]


def _net(inv):
    if 'net' not in inv._cache:
        inv._cache['net'] = (True, Net(inv))
    return inv._cache['net'][1]


def _ports_text(ports, names):
    return ', '.join('%d (%s)' % (x, names.get(x, '')) for x in ports)


@check(id='azure-cspm-network-001', service='Network', rating=5,
       title='Virtual machine management ports reachable from the Internet',
       description='SSH (22) or RDP (3389) on a VM or scale set with a public IP is allowed from any source by the effective NIC and subnet NSG rules.',
       rationale='Internet-facing SSH and RDP are continuously scanned and brute-forced and are a leading cause of VM compromise.',
       remediation='Remove the public IP and use Azure Bastion or a VPN, or restrict the NSG rule source to known administrative addresses. Consider just-in-time VM access in Defender for Cloud.',
       references=['https://learn.microsoft.com/azure/bastion/bastion-overview', 'https://learn.microsoft.com/azure/defender-for-cloud/just-in-time-access-usage', BASELINE],
       mcsb=['NS-1', 'NS-2'])
def mgmt_exposed(inv):
    from .compute import cyclecloud
    cc = cyclecloud(inv)
    for target, lbl, ports in _net(inv).exposures(inv, list(MGMT_PORTS)):
        if cc.covers(target):
            continue   # reported by azure-cspm-cyclecloud-004 / 006
        yield Finding(target, "%s: Internet can reach %s" % (lbl, _ports_text(ports, MGMT_PORTS)))


@check(id='azure-cspm-network-002', service='Network', rating=4,
       title='High-risk service ports reachable from the Internet',
       description='Database, remote management or file sharing ports (e.g. SMB, SQL, Redis, WinRM, Docker API) on a VM or scale set with a public IP are allowed from any source.',
       rationale='These services are not designed to face the Internet and are frequent targets for data theft and ransomware.',
       remediation='Remove the public IP or restrict the NSG rules to the specific source addresses that need access; prefer private connectivity.',
       references=['https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview', BASELINE],
       mcsb=['NS-1'])
def risky_exposed(inv):
    for target, lbl, ports in _net(inv).exposures(inv, list(RISKY_PORTS)):
        yield Finding(target, "%s: Internet can reach %s" % (lbl, _ports_text(ports, RISKY_PORTS)))


@check(id='azure-cspm-network-003', service='Network', rating=4,
       title='NSG allows all inbound ports from the Internet',
       description='A network security group attached to a subnet or NIC has an Allow rule for every destination port from any source.',
       rationale='An any-port rule from the Internet removes network filtering for everything behind the NSG.',
       remediation='Replace the rule with rules for the specific ports and source ranges that are required.',
       references=['https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview', BASELINE],
       mcsb=['NS-1'])
def nsg_any_port(inv):
    for nsg in _net(inv).nsgs.values():
        if not (p(nsg, 'networkInterfaces') or p(nsg, 'subnets')):
            continue
        bad = []
        for r in flat_rules(nsg):
            if low(r.get('direction')) != 'inbound' or low(r.get('access')) != 'allow' or not _from_internet(r):
                continue
            ports = [r.get('destinationPortRange')] + list(r.get('destinationPortRanges') or [])
            if any(x is not None and str(x).strip() in ('*', '0-65535', '1-65535') for x in ports):
                bad.append("%s (priority %s, protocol %s)" % (r.get('name'), r.get('priority'), r.get('protocol')))
        if bad:
            yield Finding(nsg['id'], "%s: %s" % (label(nsg), ', '.join(bad)))


@check(id='azure-cspm-network-004', service='Network', rating=2,
       title='Subnet in use without a network security group',
       description='A subnet that contains network interfaces or private endpoints has no NSG associated.',
       rationale='Without a subnet NSG, traffic between subnets and from peered networks is not filtered, and a NIC without its own NSG is fully open within the network.',
       remediation='Associate an NSG with the subnet that allows only required traffic.',
       references=['https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview', BASELINE],
       mcsb=['NS-1'])
def subnet_without_nsg(inv):
    net = _net(inv)
    for sid, sn in net.subnets.items():
        if low(sn.get('name')) in SPECIAL_SUBNETS:
            continue
        if g(sn, 'properties.networkSecurityGroup.id'):
            continue
        if not (g(sn, 'properties.ipConfigurations') or g(sn, 'properties.privateEndpoints')):
            continue
        vnet = net.subnet_vnet[sid]
        yield Finding(sn.get('id'), "Subnet %s in virtual network %s has no NSG" % (sn.get('name'), label(vnet)))


@check(id='azure-cspm-network-005', service='Network', rating=2,
       title='Network Watcher is not enabled in a region with virtual networks',
       description='A subscription has virtual networks in a region where no Network Watcher exists.',
       rationale='Network Watcher provides flow logs, connection troubleshooting and topology needed for network monitoring and investigations.',
       remediation='Enable Network Watcher for the region: az network watcher configure -g NetworkWatcherRG -l <region> --enabled true',
       references=['https://learn.microsoft.com/azure/network-watcher/network-watcher-create', BASELINE],
       mcsb=['LT-4'])
def network_watcher(inv):
    watchers = set((sub_of(w['id']), low(w.get('location'))) for w in inv.resources('microsoft.network/networkwatchers'))
    seen = set()
    for vnet in _net(inv).vnets:
        key = (sub_of(vnet['id']), low(vnet.get('location')))
        if key in watchers or key in seen:
            continue
        seen.add(key)
        rid = '/subscriptions/%s/providers/Microsoft.Network/locations/%s/networkWatcher' % key
        yield Finding(rid, "No Network Watcher in region %s (virtual network %s and possibly others)" % (key[1], vnet.get('name')))


def _flow_logs(inv):
    return [f for f in inv.resources('microsoft.network/networkwatchers/flowlogs') if p(f, 'enabled') is not False]


@check(id='azure-cspm-network-006', service='Network', rating=2,
       title='Virtual network traffic is not captured by flow logs',
       description='Neither a VNet flow log nor NSG flow logs on all of its subnets cover the virtual network.',
       rationale='Flow logs record which addresses talked to which on what ports; without them lateral movement and data exfiltration cannot be investigated.',
       remediation='Create a VNet flow log for the virtual network: az network watcher flow-log create --location <region> --name <name> --vnet <vnet> --storage-account <account>',
       references=['https://learn.microsoft.com/azure/network-watcher/vnet-flow-logs-overview', BASELINE],
       mcsb=['LT-4'])
def flow_logs(inv):
    targets = set(low(p(f, 'targetResourceId')) for f in _flow_logs(inv))
    for vnet in _net(inv).vnets:
        if low(vnet['id']) in targets:
            continue
        subnets = p(vnet, 'subnets') or []
        nsg_ids = [low(g(sn, 'properties.networkSecurityGroup.id')) for sn in subnets]
        if subnets and all(n and n in targets for n in nsg_ids):
            continue
        yield Finding(vnet['id'], "%s has no VNet flow log (and not all subnet NSGs have flow logs)" % label(vnet))


@check(id='azure-cspm-network-007', service='Network', rating=1,
       title='Flow log retention shorter than 90 days',
       description='A flow log deletes records after fewer than 90 days.',
       rationale='Intrusions are often discovered weeks or months later; short retention removes the evidence needed to scope them.',
       remediation='Set the flow log retention to 90 days or more (or 0 to keep indefinitely), or send the logs to Log Analytics with longer retention.',
       references=['https://learn.microsoft.com/azure/network-watcher/vnet-flow-logs-overview', BASELINE],
       mcsb=['LT-6'])
def flow_log_retention(inv):
    for f in _flow_logs(inv):
        days = p(f, 'retentionPolicy.days') or 0
        if is_true(p(f, 'retentionPolicy.enabled')) and 0 < int(days) < 90:
            yield Finding(f['id'], "Flow log %s keeps data for %s days" % (f.get('name'), days))


@check(id='azure-cspm-network-008', service='Network', rating=1,
       title='Internet-facing virtual network without DDoS protection',
       description='A virtual network contains resources with public IP addresses, but neither DDoS Network Protection on the VNet nor DDoS IP Protection on those IPs is enabled.',
       rationale='Basic infrastructure protection does not provide adaptive tuning, attack telemetry or cost protection for Internet-facing workloads.',
       remediation='Enable DDoS Network Protection on the virtual network or DDoS IP Protection on critical public IPs, based on the business impact of downtime.',
       references=['https://learn.microsoft.com/azure/ddos-protection/ddos-protection-overview', BASELINE],
       mcsb=['NS-5'])
def ddos(inv):
    net = _net(inv)
    by_vnet = {}
    for nic in net.nics:
        for ipc in p(nic, 'ipConfigurations') or []:
            pip_id = g(ipc, 'properties.publicIPAddress.id')
            sn = low(g(ipc, 'properties.subnet.id'))
            if pip_id and sn in net.subnet_vnet:
                by_vnet.setdefault(low(net.subnet_vnet[sn]['id']), []).append(net.pips.get(low(pip_id)) or {})
    for vnet in net.vnets:
        pips = by_vnet.get(low(vnet['id']))
        if not pips or is_true(p(vnet, 'enableDdosProtection')):
            continue
        unprotected = [x for x in pips if low(p(x, 'ddosSettings.protectionMode')) != 'enabled']
        if unprotected:
            yield Finding(vnet['id'], "%s has %d public IP(s) without DDoS protection" % (label(vnet), len(unprotected)))


def _appgw_public(agw):
    return any(g(fe, 'properties.publicIPAddress.id') for fe in p(agw, 'frontendIPConfigurations') or [])


@check(id='azure-cspm-network-009', service='Network', rating=3,
       title='Internet-facing Application Gateway without a web application firewall',
       description='An Application Gateway with a public frontend does not use the WAF SKU or a WAF policy.',
       rationale='A WAF blocks common web attacks (SQL injection, cross-site scripting, known exploits) before they reach the application.',
       remediation='Move the gateway to the WAF_v2 SKU and associate a WAF policy in Prevention mode.',
       references=['https://learn.microsoft.com/azure/web-application-firewall/ag/ag-overview', BASELINE],
       mcsb=['NS-6'])
def appgw_waf(inv):
    for agw in inv.resources('microsoft.network/applicationgateways'):
        if not _appgw_public(agw):
            continue
        tier = low(p(agw, 'sku.tier'))
        has_waf = tier.startswith('waf') or p(agw, 'firewallPolicy.id') or is_true(p(agw, 'webApplicationFirewallConfiguration.enabled'))
        if not has_waf:
            yield Finding(agw['id'], "%s (SKU tier %s) has no WAF" % (label(agw), p(agw, 'sku.tier')))


@check(id='azure-cspm-network-010', service='Network', rating=3,
       title='Web application firewall is disabled or in detection mode',
       description='A WAF policy or Application Gateway WAF configuration in use is disabled or only detects (does not block) attacks.',
       rationale='In detection mode attacks are logged but still reach the application.',
       remediation='After tuning exclusions, switch the WAF policy to Prevention mode and make sure it is enabled.',
       references=['https://learn.microsoft.com/azure/web-application-firewall/ag/policy-overview', BASELINE],
       mcsb=['NS-6'])
def waf_mode(inv):
    for pol in inv.resources('microsoft.network/applicationgatewaywebapplicationfirewallpolicies'):
        if not (p(pol, 'applicationGateways') or p(pol, 'httpListeners') or p(pol, 'pathBasedRules')):
            continue
        state, mode = p(pol, 'policySettings.state') or 'Enabled', p(pol, 'policySettings.mode') or 'Detection'
        if low(state) != 'enabled' or low(mode) != 'prevention':
            yield Finding(pol['id'], "%s: state=%s, mode=%s" % (label(pol), state, mode))
    for pol in inv.resources('microsoft.network/frontdoorwebapplicationfirewallpolicies'):
        if not (p(pol, 'frontendEndpointLinks') or p(pol, 'securityPolicyLinks')):
            continue
        state, mode = p(pol, 'policySettings.enabledState') or 'Enabled', p(pol, 'policySettings.mode') or 'Detection'
        if low(state) != 'enabled' or low(mode) != 'prevention':
            yield Finding(pol['id'], "%s: enabledState=%s, mode=%s" % (label(pol), state, mode))
    for agw in inv.resources('microsoft.network/applicationgateways'):
        cfg = p(agw, 'webApplicationFirewallConfiguration')
        if cfg and not p(agw, 'firewallPolicy.id'):
            if not is_true(cfg.get('enabled')) or low(cfg.get('firewallMode')) != 'prevention':
                yield Finding(agw['id'], "%s: WAF enabled=%s, firewallMode=%s" % (label(agw), cfg.get('enabled'), cfg.get('firewallMode')))


@check(id='azure-cspm-network-011', service='Network', rating=1,
       title='Unattached public IP address',
       description='A public IP address is not associated with any resource.',
       rationale='Unused public IPs are billed, and are easily re-associated with a resource by mistake, exposing it to the Internet.',
       remediation='Delete public IP addresses that are no longer needed.',
       references=['https://learn.microsoft.com/azure/virtual-network/ip-services/public-ip-addresses', BASELINE],
       mcsb=['AM-3'])
def unattached_pip(inv):
    for pip in _net(inv).pips.values():
        if not p(pip, 'ipConfiguration') and not p(pip, 'natGateway') and not p(pip, 'linkedPublicIPAddress'):
            yield Finding(pip['id'], "%s (%s) is not associated with any resource" % (label(pip), p(pip, 'ipAddress') or 'no address'))


OLD_AGW_POLICIES = ('appgwsslpolicy20150501', 'appgwsslpolicy20170401')


@check(id='azure-cspm-network-012', service='Network', rating=3,
       title='Application Gateway TLS policy allows TLS 1.0 or 1.1',
       description='The Application Gateway uses a predefined or custom TLS policy that accepts TLS 1.0 or 1.1.',
       rationale='Old TLS versions and the cipher suites that come with them are vulnerable to downgrade and decryption attacks.',
       remediation='Select the AppGwSslPolicy20220101 (or newer) predefined policy, or a custom policy with minimum protocol TLSv1_2.',
       references=['https://learn.microsoft.com/azure/application-gateway/application-gateway-ssl-policy-overview', BASELINE],
       mcsb=['DP-3'])
def appgw_tls(inv):
    for agw in inv.resources('microsoft.network/applicationgateways'):
        pol = p(agw, 'sslPolicy')
        tier = low(p(agw, 'sku.tier'))
        if not pol:
            if tier in ('standard', 'waf'):
                yield Finding(agw['id'], "%s (v1 SKU) uses the default TLS policy, which allows TLS 1.0" % label(agw))
            continue
        name = low(pol.get('policyName'))
        minimum = low(pol.get('minProtocolVersion'))
        if name in OLD_AGW_POLICIES or minimum in ('tlsv1_0', 'tlsv1_1'):
            yield Finding(agw['id'], "%s: policyName=%s, minProtocolVersion=%s" % (label(agw), pol.get('policyName'), pol.get('minProtocolVersion')))


@check(id='azure-cspm-network-013', service='Network', rating=2,
       title='Azure Firewall threat intelligence filtering is off',
       description='Threat intelligence based filtering is turned off on the Azure Firewall or its firewall policy.',
       rationale='Threat intelligence mode alerts on or blocks traffic to and from known malicious IP addresses and domains.',
       remediation='Set threat intelligence mode to "Alert and deny" on the firewall policy.',
       references=['https://learn.microsoft.com/azure/firewall/threat-intel', BASELINE],
       mcsb=['NS-3'])
def firewall_threat_intel(inv):
    for fw in inv.resources('microsoft.network/azurefirewalls'):
        if not p(fw, 'firewallPolicy.id') and low(p(fw, 'threatIntelMode')) == 'off':
            yield Finding(fw['id'], "%s has threatIntelMode=Off" % label(fw))
    for pol in inv.resources('microsoft.network/firewallpolicies'):
        if low(p(pol, 'threatIntelMode')) == 'off':
            yield Finding(pol['id'], "%s has threatIntelMode=Off" % label(pol))


# --------------------------------------------------------------------------
# Front Door WAF
# --------------------------------------------------------------------------
AFD_API = '?api-version=2025-06-01'


@check(id='azure-cspm-network-014', service='Network', rating=3,
       title='Front Door endpoint without a web application firewall',
       description='A domain served by Azure Front Door (Standard, Premium or classic) has no WAF policy associated with it.',
       rationale='Front Door endpoints are public by design. Without a WAF, common web attacks go straight to the application, and an unprotected default domain can be used to get around a WAF on the custom domain.',
       remediation='Add a security policy that associates a WAF policy in Prevention mode with every domain of the profile. Disable the default domain on routes that only need a custom domain.',
       references=['https://learn.microsoft.com/azure/web-application-firewall/afds/afds-overview', BASELINE],
       mcsb=['NS-6'])
def frontdoor_waf(inv):
    for fd in inv.resources('microsoft.network/frontdoors'):
        if low(p(fd, 'enabledState')) == 'disabled':
            continue
        bare = [g(e, 'properties.hostName') or e.get('name') for e in p(fd, 'frontendEndpoints') or []
                if not g(e, 'properties.webApplicationFirewallPolicyLink.id')]
        if bare:
            yield Finding(fd['id'], "Front Door (classic) %s: no WAF on %s" % (label(fd), ', '.join(str(b) for b in bare)))

    profiles = [c for c in inv.resources('microsoft.cdn/profiles') if 'frontdoor' in low(g(c, 'sku.name'))]
    if not profiles:
        return
    policies = dict((low(r['id']), v) for r, v in inv.child_lists(profiles, '/securityPolicies' + AFD_API))
    domains = dict((low(r['id']), v) for r, v in inv.child_lists(profiles, '/customDomains' + AFD_API))
    endpoints = dict((low(r['id']), v) for r, v in inv.child_lists(profiles, '/afdEndpoints' + AFD_API))
    active = [e for v in endpoints.values() for e in v if low(p(e, 'enabledState') or 'Enabled') == 'enabled']
    # the *.azurefd.net name only answers when a route links to the default domain
    served = set(low(e['id']) for e, routes in inv.child_lists(active, '/routes' + AFD_API)
                 if any(low(p(r, 'enabledState') or 'Enabled') == 'enabled' and low(p(r, 'linkToDefaultDomain')) == 'enabled' for r in routes))
    for prof in profiles:
        pid = low(prof['id'])
        if pid not in policies or pid not in domains or pid not in endpoints:
            continue   # unreadable: already recorded as partially evaluated
        covered = set()
        for pol in policies[pid]:
            for assoc in p(pol, 'parameters.associations') or []:
                covered.update(low(d.get('id')) for d in assoc.get('domains') or [])
        bare = [p(e, 'hostName') or e.get('name') for e in endpoints[pid] if low(e['id']) in served and low(e['id']) not in covered]
        bare += [p(d, 'hostName') or d.get('name') for d in domains[pid] if low(d['id']) not in covered]
        if bare:
            yield Finding(prof['id'], "Front Door %s: no WAF on %s" % (label(prof), ', '.join(str(b) for b in bare)))


@check(id='azure-cspm-network-015', service='Network', rating=2,
       title='VM network interface has IP forwarding enabled',
       description='IP forwarding is enabled on a network interface attached to a VM, so the VM can receive and send traffic that is not addressed to it.',
       rationale='Only routers and network appliances need this. On any other VM it lets an attacker relay or intercept traffic between networks.',
       remediation='az network nic update -n <nic> -g <rg> --ip-forwarding false. Accept the finding for firewalls, routers and other network appliances.',
       references=['https://learn.microsoft.com/azure/virtual-network/virtual-network-network-interface', BASELINE],
       mcsb=['NS-3'])
def ip_forwarding(inv):
    from .compute import _managed_elsewhere
    for nic in _net(inv).nics:
        vm = p(nic, 'virtualMachine.id')
        if vm and is_true(p(nic, 'enableIPForwarding')) and not _managed_elsewhere(nic):
            yield Finding(nic['id'], "%s on VM %s forwards IP traffic" % (label(nic), name_of(vm)))


@check(id='azure-cspm-network-016', service='Network', rating=3,
       title='Point-to-site VPN accepts users without Microsoft Entra ID',
       description='The point-to-site configuration of a VPN gateway or Virtual WAN allows certificate or RADIUS authentication.',
       rationale='Client certificates can be copied to other machines and do not stop working when someone leaves. Microsoft Entra ID adds multifactor authentication, Conditional Access and central revocation.',
       remediation='Configure point-to-site for Microsoft Entra ID authentication (OpenVPN protocol), move users, then remove the certificate and RADIUS options. If RADIUS already enforces MFA, the finding can be accepted.',
       references=['https://learn.microsoft.com/azure/vpn-gateway/point-to-site-entra-gateway', BASELINE],
       mcsb=['IM-1', 'IM-6'])
def vpn_auth(inv):
    found = []
    for gw in inv.resources('microsoft.network/virtualnetworkgateways'):
        cfg = p(gw, 'vpnClientConfiguration') or {}
        if g(cfg, 'vpnClientAddressPool.addressPrefixes'):   # point-to-site is configured
            found.append((gw, cfg.get('vpnAuthenticationTypes') or ['Certificate']))
    for conf in inv.resources('microsoft.network/vpnserverconfigurations'):
        found.append((conf, p(conf, 'vpnAuthenticationTypes') or []))
    for r, types in found:
        other = [t for t in types if low(t) != 'aad']
        if other:
            yield Finding(r['id'], "%s allows point-to-site authentication with: %s" % (label(r), ', '.join(other)))


JIT = '/subscriptions/{sub}/providers/Microsoft.Security/jitNetworkAccessPolicies?api-version=2020-01-01'
PRIVATE_SOURCES = re.compile(r'^(virtualnetwork$|azureloadbalancer$|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)')


def allows_external(nsg, port):
    """An inbound allow rule opens the port to some public source (any range, not only the whole Internet)."""
    for r in flat_rules(nsg):
        if low(r.get('direction')) != 'inbound' or low(r.get('access')) != 'allow' or low(r.get('protocol') or '*') not in ('*', 'tcp'):
            continue
        ports = [r.get('destinationPortRange')] + list(r.get('destinationPortRanges') or [])
        srcs = [r.get('sourceAddressPrefix')] + list(r.get('sourceAddressPrefixes') or [])
        if any(x is not None and _port_in(port, x) for x in ports) and any(s and not PRIVATE_SOURCES.match(low(s)) for s in srcs):
            return True
    return False


@check(id='azure-cspm-network-017', service='Network', rating=2,
       title='VM management ports stay open without just-in-time access',
       description='A VM with a public IP permanently allows SSH or RDP from selected public addresses, and just-in-time access is not used although Defender for Servers is enabled. VMs open to the whole Internet are reported by azure-cspm-network-001 instead.',
       rationale='Allowed address ranges tend to grow and go stale. Just-in-time access keeps the ports closed and opens them for a limited time, with a record of who asked.',
       remediation='Enable just-in-time VM access for the VM in Defender for Cloud (needs Defender for Servers Plan 2), or use Azure Bastion and remove the rule.',
       references=['https://learn.microsoft.com/azure/defender-for-cloud/just-in-time-access-usage', BASELINE],
       mcsb=['PA-2', 'NS-1'])
def jit_access(inv):
    from .defender import _pricings
    net = _net(inv)
    internet = set(low(t) for t, _, _ in net.exposures(inv, list(MGMT_PORTS)))
    by_sub = {}
    for nic in net.nics:
        vm = p(nic, 'virtualMachine.id')
        if not vm or low(vm) in internet:
            continue
        for ipc in p(nic, 'ipConfigurations') or []:
            if not g(ipc, 'properties.publicIPAddress.id'):
                continue
            nsgs = [net.nsgs.get(low(p(nic, 'networkSecurityGroup.id'))), net.subnet_nsg(g(ipc, 'properties.subnet.id') or '')]
            nsgs = [n for n in nsgs if n is not None]
            ports = [x for x in MGMT_PORTS if nsgs and all(allows_external(n, x) for n in nsgs)]
            if ports:
                by_sub.setdefault(sub_of(vm), {}).setdefault(low(vm), (vm, set()))[1].update(ports)
    licensed = []
    for sub in [s for s in inv.sub_ids if s in by_sub]:
        try:
            if low(p(_pricings(inv, sub).get('virtualmachines', {}), 'pricingTier')) == 'standard':
                licensed.append(sub)   # otherwise azure-cspm-defender-001 applies
        except NotEvaluated as e:
            inv.skip("subscription %s: %s" % (inv.sub_name(sub), str(e)))
    for sub, policies in inv.per_subscription(JIT, licensed):
        jit = set(low(v.get('id')) for x in policies for v in p(x, 'virtualMachines') or [])
        for key, (vm, ports) in by_sub[sub].items():
            if key not in jit:
                yield Finding(vm, "VM %s: %s permanently allowed from selected public addresses" % (name_of(vm), _ports_text(sorted(ports), MGMT_PORTS)))
