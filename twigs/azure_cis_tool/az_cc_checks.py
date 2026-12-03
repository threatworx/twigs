"""
Azure CycleCloud misconfiguration checks (ARM / control-plane only).

These checks run as part of 'twigs azure_cis' for every subscription that
contains an Azure CycleCloud deployment. Subscriptions without CycleCloud
produce no findings and cost one extra 'az vm list' / 'az vmss list' call.

Detection:
  * CycleCloud server  - VM created from the 'azurecyclecloud' marketplace
                         publisher (or an image offer containing 'cyclecloud')
  * Cluster nodes      - VMs / VM scale sets carrying the tags CycleCloud
                         stamps on every node ('CycleCloudCluster' on v8.2+,
                         'ClusterId' on older releases)
  * Locker storage     - storage accounts in the CycleCloud server's
                         resource group

All checks only need read access to ARM (built-in 'Reader' role).
"""
import json
import logging
import re
import subprocess

from . import az_cc_metadata

INTERNET_SOURCES = ('*', '0.0.0.0/0', '0.0.0.0', 'internet', 'any', '::/0')
CC_SERVER_PORTS = [22, 80, 443, 8080, 8443, 3389]
CC_NODE_PORTS = [22, 3389, 6817, 6818, 6819]
PRIVILEGED_ROLES = ('owner', 'contributor', 'user access administrator',
                    'role based access control administrator')
NODE_TAGS = ('cyclecloudcluster', 'clusterid')

# CC-14: vCPU quota families used for HPC / GPU work (az vm list-usage name.value),
# e.g. standardHBv4Family, standardHFamily, standardNDAMSv4_A100Family
HPC_QUOTA_FAMILY_RE = re.compile(r'^standard(h|hb|hc|hx|nc|nd|nv|ng)[a-z0-9_]*family$', re.IGNORECASE)
QUOTA_MIN_UNUSED_VCPUS = 1000   # flag only when at least this many vCPUs are unused ...
QUOTA_MAX_USED_PCT = 20         # ... and less than this % of the quota is in use


def _az(cmd, subid):
    """Run an az CLI command scoped to subid, return parsed JSON or None."""
    full = 'az ' + cmd + ' --subscription "' + subid + '" --output json --only-show-errors'
    try:
        out = subprocess.run(full, shell=True, capture_output=True, text=True)
    except Exception as e:
        logging.debug("Error running az command [%s]: %s", full, str(e))
        return None
    if out.returncode != 0:
        logging.debug("az command [%s] failed: %s", full, out.stderr.strip())
        return None
    try:
        return json.loads(out.stdout) if out.stdout.strip() else None
    except ValueError:
        logging.debug("Unable to parse output of az command [%s]", full)
        return None


def _lower_keys(d):
    return {str(k).lower(): v for k, v in (d or {}).items()}


def _is_cc_server(vm):
    img = ((vm.get('storageProfile') or {}).get('imageReference')) or {}
    publisher = (img.get('publisher') or '').lower()
    offer = (img.get('offer') or '').lower()
    return publisher == 'azurecyclecloud' or 'cyclecloud' in offer


def _cc_cluster(resource):
    tags = _lower_keys(resource.get('tags'))
    for t in NODE_TAGS:
        if tags.get(t):
            return tags.get('clustername') or tags.get(t)
    return None


def _rg_of(resource_id):
    parts = (resource_id or '').split('/')
    for i, p in enumerate(parts):
        if p.lower() == 'resourcegroups' and i + 1 < len(parts):
            return parts[i + 1].lower()
    return ''


# --------------------------------------------------------------------------
# NSG evaluation
# --------------------------------------------------------------------------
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


def _rule_matches(rule, port):
    if (rule.get('direction') or '').lower() != 'inbound':
        return False
    if (rule.get('protocol') or '*').lower() not in ('*', 'tcp'):
        return False
    srcs = [rule.get('sourceAddressPrefix')] + (rule.get('sourceAddressPrefixes') or [])
    if not any(s is not None and str(s).lower() in INTERNET_SOURCES for s in srcs):
        return False
    ports = [rule.get('destinationPortRange')] + (rule.get('destinationPortRanges') or [])
    return any(p is not None and _port_in(port, p) for p in ports)


def _nsg_allows_internet(nsg, port):
    """True if NSG lets Internet traffic reach port. None NSG means no filtering."""
    if nsg is None:
        return True
    rules = sorted(nsg.get('securityRules') or [], key=lambda r: r.get('priority', 65000))
    for r in rules:
        if _rule_matches(r, port):
            return (r.get('access') or '').lower() == 'allow'
    return False  # default DenyAllInBound


class _Ctx(object):
    """Lazily fetched, per-subscription ARM data."""

    def __init__(self, subid):
        self.subid = subid
        self._cache = {}

    def _get(self, key, cmd):
        if key not in self._cache:
            self._cache[key] = _az(cmd, self.subid) or []
        return self._cache[key]

    def nics(self):
        return {n['id'].lower(): n for n in self._get('nics', 'network nic list')}

    def nsgs(self):
        return {n['id'].lower(): n for n in self._get('nsgs', 'network nsg list')}

    def subnets(self):
        res = {}
        for vnet in self._get('vnets', 'network vnet list'):
            for s in vnet.get('subnets') or []:
                res[s['id'].lower()] = s
        return res

    def role_assignments(self):
        return self._get('ra', 'role assignment list --all --include-inherited')

    def storage_accounts(self):
        return self._get('sa', 'storage account list')

    def nsg_for(self, nsg_ref):
        if not nsg_ref or not nsg_ref.get('id'):
            return None
        return self.nsgs().get(nsg_ref['id'].lower())


def _nic_exposure(ctx, nic, ports):
    """Return (has_public_ip, [internet-reachable ports]) for a NIC."""
    has_pip = False
    open_ports = set()
    nic_nsg = ctx.nsg_for(nic.get('networkSecurityGroup'))
    for ipc in nic.get('ipConfigurations') or []:
        if not ipc.get('publicIpAddress') and not ipc.get('publicIPAddress'):
            continue
        has_pip = True
        subnet = ctx.subnets().get(((ipc.get('subnet') or {}).get('id') or '').lower()) or {}
        subnet_nsg = ctx.nsg_for(subnet.get('networkSecurityGroup'))
        for p in ports:
            if _nsg_allows_internet(nic_nsg, p) and _nsg_allows_internet(subnet_nsg, p):
                open_ports.add(p)
    return has_pip, sorted(open_ports)


def _vm_exposure(ctx, vm, ports):
    nics = ctx.nics()
    has_pip, open_ports = False, set()
    for ref in (vm.get('networkProfile') or {}).get('networkInterfaces') or []:
        nic = nics.get((ref.get('id') or '').lower())
        if nic is None:
            continue
        pip, op = _nic_exposure(ctx, nic, ports)
        has_pip = has_pip or pip
        open_ports.update(op)
    return has_pip, sorted(open_ports)


def _vmss_exposure(ctx, vmss, ports):
    """Evaluate exposure from the scale set model (NIC configs + subnet NSGs)."""
    nprof = ((vmss.get('virtualMachineProfile') or {}).get('networkProfile')) or {}
    has_pip, open_ports = False, set()
    for nc in nprof.get('networkInterfaceConfigurations') or []:
        nic_nsg = ctx.nsg_for(nc.get('networkSecurityGroup'))
        for ipc in nc.get('ipConfigurations') or []:
            if not (ipc.get('publicIpAddressConfiguration') or ipc.get('publicIPAddressConfiguration')):
                continue
            has_pip = True
            subnet = ctx.subnets().get(((ipc.get('subnet') or {}).get('id') or '').lower()) or {}
            subnet_nsg = ctx.nsg_for(subnet.get('networkSecurityGroup'))
            for p in ports:
                if _nsg_allows_internet(nic_nsg, p) and _nsg_allows_internet(subnet_nsg, p):
                    open_ports.add(p)
    return has_pip, sorted(open_ports)


def _principal_ids(resource):
    ident = resource.get('identity') or {}
    ids = []
    if ident.get('principalId'):
        ids.append(('system-assigned', ident['principalId']))
    for uid, v in (ident.get('userAssignedIdentities') or {}).items():
        if v and v.get('principalId'):
            ids.append((uid.split('/')[-1], v['principalId']))
    return ids


def _broad_privileged_assignments(ctx, principal_id):
    sub_scope = '/subscriptions/' + ctx.subid.lower()
    found = []
    for ra in ctx.role_assignments():
        if (ra.get('principalId') or '').lower() != principal_id.lower():
            continue
        role = (ra.get('roleDefinitionName') or '').lower()
        scope = (ra.get('scope') or '').lower().rstrip('/')
        if role not in PRIVILEGED_ROLES:
            continue
        if scope in ('', '/', sub_scope) or scope.startswith('/providers/microsoft.management/'):
            found.append((ra.get('roleDefinitionName'), ra.get('scope') or '/'))
    return found


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------
def _finding(check_id, resource_id, details):
    return {'check_id': check_id, 'resource_id': resource_id, 'details': details}


def _check_identity(ctx, resource, label, check_id):
    res = []
    for ident, pid in _principal_ids(resource):
        for role, scope in _broad_privileged_assignments(ctx, pid):
            res.append(_finding(check_id, resource['id'],
                "%s managed identity [%s] (principal %s) holds role [%s] at scope [%s]"
                % (label, ident, pid, role, scope)))
    return res


def _check_server(ctx, vm):
    res = []
    vid, name = vm['id'], vm['name']
    if not _principal_ids(vm):
        res.append(_finding('CC-2', vid,
            "CycleCloud server [%s] has no managed identity; it must use a service principal secret to manage Azure resources" % name))
    res.extend(_check_identity(ctx, vm, "CycleCloud server [%s]" % name, 'CC-1'))
    has_pip, open_ports = _vm_exposure(ctx, vm, CC_SERVER_PORTS)
    if has_pip:
        res.append(_finding('CC-3', vid, "CycleCloud server [%s] has a public IP address" % name))
    if open_ports:
        res.append(_finding('CC-4', vid,
            "CycleCloud server [%s] is reachable from the Internet on TCP port(s) %s" % (name, ', '.join(str(p) for p in open_ports))))
    if not ((vm.get('securityProfile') or {}).get('encryptionAtHost')):
        res.append(_finding('CC-11', vid, "CycleCloud server [%s] does not have encryption at host enabled" % name))
    return res


def _check_node(ctx, node, cluster, is_vmss):
    res = []
    nid, name = node['id'], node['name']
    kind = 'scale set' if is_vmss else 'VM'
    label = "Cluster [%s] node %s [%s]" % (cluster, kind, name)
    has_pip, open_ports = (_vmss_exposure if is_vmss else _vm_exposure)(ctx, node, CC_NODE_PORTS)
    if has_pip:
        res.append(_finding('CC-5', nid, "%s has a public IP address" % label))
    if open_ports:
        res.append(_finding('CC-6', nid, "%s is reachable from the Internet on TCP port(s) %s"
                            % (label, ', '.join(str(p) for p in open_ports))))
    res.extend(_check_identity(ctx, node, label, 'CC-7'))
    sec = (node.get('virtualMachineProfile') or {}).get('securityProfile') if is_vmss else node.get('securityProfile')
    if not ((sec or {}).get('encryptionAtHost')):
        res.append(_finding('CC-11', nid, "%s does not have encryption at host enabled" % label))
    return res


def _check_locker(sa):
    res = []
    sid, name = sa['id'], sa['name']
    label = "Storage account [%s] (CycleCloud server resource group)" % name
    if sa.get('allowBlobPublicAccess') is not False:
        res.append(_finding('CC-8', sid, "%s does not disallow anonymous blob access (allowBlobPublicAccess=%s)"
                            % (label, sa.get('allowBlobPublicAccess'))))
    public = (sa.get('publicNetworkAccess') or 'Enabled').lower() != 'disabled'
    default_action = ((sa.get('networkRuleSet') or {}).get('defaultAction') or 'Allow').lower()
    if public and default_action == 'allow':
        res.append(_finding('CC-9', sid, "%s accepts traffic from all networks (publicNetworkAccess=%s, networkRuleSet.defaultAction=%s)"
                            % (label, sa.get('publicNetworkAccess'), default_action)))
    if sa.get('allowSharedKeyAccess') is not False:
        res.append(_finding('CC-10', sid, "%s allows shared key authorization (allowSharedKeyAccess=%s)"
                            % (label, sa.get('allowSharedKeyAccess'))))
    tls = sa.get('minimumTlsVersion') or 'TLS1_0'
    if sa.get('enableHttpsTrafficOnly') is False or tls in ('TLS1_0', 'TLS1_1'):
        res.append(_finding('CC-12', sid, "%s permits insecure transport (enableHttpsTrafficOnly=%s, minimumTlsVersion=%s)"
                            % (label, sa.get('enableHttpsTrafficOnly'), tls)))
    return res


def _budget_notifies(budget):
    """True if the budget has at least one enabled notification with a recipient."""
    for n in (budget.get('notifications') or {}).values():
        n = _lower_keys(n)
        if n.get('enabled') in (False, 'false', 'False'):
            continue
        if n.get('contactemails') or n.get('contactroles') or n.get('contactgroups'):
            return True
    return False


def _describe_budgets(budgets):
    return ', '.join('%s (%s %s, no enabled notification with recipients)'
                     % (b.get('name'), b.get('amount'), b.get('timeGrain') or b.get('time_grain') or '')
                     for b in budgets)


def _check_budgets(subid, subname, servers, nodes):
    """CC-13: resource groups running CycleCloud clusters with no effective cost budget
    at the subscription or resource group scope."""
    sub_budgets = _az('consumption budget list', subid)
    if sub_budgets is None:
        logging.warning("Unable to read cost budgets for subscription [%s]; skipping CycleCloud budget check (CC-13)", subname)
        return []
    # only subscription-scope budgets cover every resource group
    sub_budgets = [b for b in sub_budgets if '/resourcegroups/' not in (b.get('id') or '').lower()]
    if any(_budget_notifies(b) for b in sub_budgets):
        return []

    rg_clusters = {}
    for node, cluster, _ in nodes:
        rg_clusters.setdefault(_rg_of(node['id']), set()).add(cluster)
    if not rg_clusters:   # clusters scaled to zero: fall back to the server resource group(s)
        for vm in servers:
            rg_clusters.setdefault(_rg_of(vm['id']), set())

    res = []
    for rg in sorted(rg_clusters):
        rg_budgets = _az('consumption budget list -g "%s"' % rg, subid)
        if rg_budgets is None:
            logging.warning("Unable to read cost budgets for resource group [%s]; skipping CC-13 for it", rg)
            continue
        if any(_budget_notifies(b) for b in rg_budgets):
            continue
        clusters = ', '.join(sorted(c for c in rg_clusters[rg] if c)) or 'CycleCloud server only'
        details = ("Resource group [%s] (clusters: %s) has no cost budget with alerting, and neither does subscription [%s]."
                   % (rg, clusters, subname))
        if sub_budgets or rg_budgets:
            details += " Existing budget(s): " + _describe_budgets(sub_budgets + rg_budgets) + "."
        res.append(_finding('CC-13', '/subscriptions/%s/resourceGroups/%s' % (subid, rg), details))
    return res


def _check_quotas(subid, servers, nodes):
    """CC-14: HPC / GPU vCPU quota far above current use in regions where CycleCloud runs."""
    locations = set((r.get('location') or '').lower() for r in servers + [n[0] for n in nodes])
    locations.discard('')
    res = []
    for loc in sorted(locations):
        usages = _az('vm list-usage --location "%s"' % loc, subid)
        if usages is None:
            logging.warning("Unable to read vCPU quota usage for region [%s]; skipping CC-14 for it", loc)
            continue
        for u in usages:
            fam = (u.get('name') or {}).get('value') or ''
            if not HPC_QUOTA_FAMILY_RE.match(fam):
                continue
            try:
                limit, used = int(u.get('limit') or 0), int(u.get('currentValue') or 0)
            except (TypeError, ValueError):
                continue
            if limit - used >= QUOTA_MIN_UNUSED_VCPUS and used * 100 < limit * QUOTA_MAX_USED_PCT:
                local = (u.get('name') or {}).get('localizedValue') or u.get('localName') or fam
                res.append(_finding('CC-14',
                    '/subscriptions/%s/providers/Microsoft.Compute/locations/%s/usages/%s' % (subid, loc, fam),
                    "Region [%s] quota [%s]: %d of %d vCPUs in use (%.0f%%); %d vCPUs of unused headroom"
                    % (loc, local, used, limit, (used * 100.0 / limit) if limit else 0, limit - used)))
    return res


def run_checks(subid, subname):
    """Run CycleCloud checks for one subscription. Returns a list of findings:
    dicts with keys check_id, resource_id, details, subscription."""
    vms = _az('vm list', subid) or []
    vmsss = _az('vmss list', subid) or []
    servers = [v for v in vms if _is_cc_server(v)]
    nodes = [(v, _cc_cluster(v), False) for v in vms if v not in servers and _cc_cluster(v)]
    nodes += [(s, _cc_cluster(s), True) for s in vmsss if _cc_cluster(s)]
    if not servers and not nodes:
        logging.debug("No Azure CycleCloud resources found in subscription [%s]", subname)
        return []

    logging.info("Found Azure CycleCloud in subscription [%s]: %d server(s), %d cluster node resource(s)",
                 subname, len(servers), len(nodes))
    ctx = _Ctx(subid)
    findings = []
    for vm in servers:
        try:
            findings.extend(_check_server(ctx, vm))
        except Exception as e:
            logging.error("CycleCloud server checks failed for [%s]: %s", vm.get('name'), str(e))
    for node, cluster, is_vmss in nodes:
        try:
            findings.extend(_check_node(ctx, node, cluster, is_vmss))
        except Exception as e:
            logging.error("CycleCloud node checks failed for [%s]: %s", node.get('name'), str(e))
    server_rgs = set(_rg_of(vm['id']) for vm in servers)
    if server_rgs:
        for sa in ctx.storage_accounts():
            if _rg_of(sa['id']) in server_rgs:
                findings.extend(_check_locker(sa))
    for name, fn in (('budget', lambda: _check_budgets(subid, subname, servers, nodes)),
                     ('quota', lambda: _check_quotas(subid, servers, nodes))):
        try:
            findings.extend(fn())
        except Exception as e:
            logging.error("CycleCloud %s checks failed for subscription [%s]: %s", name, subname, str(e))
    for f in findings:
        f['subscription'] = subid
    return findings


def to_issues(findings, asset_id):
    issues = []
    for f in findings:
        md = az_cc_metadata.az_cc_metadata[f['check_id']]
        details = "Category: " + md['category'] + "\n\n"
        details += "Description: " + md['description'] + "\n\n"
        details += "Rationale: " + md['rationale'] + "\n\n"
        details += "Findings:\n" + f['details'] + "\n\n"
        details += "Subscription: " + f['subscription'] + "\n\n"
        details += "Remediation: " + md['remediation'] + "\n\n"
        details += "Recommendation: " + md['recommendation'] + "\n\n"
        issues.append({
            'twc_id': 'azure-cyclecloud-' + f['check_id'].lower(),
            'asset_id': asset_id,
            'twc_title': md['title'],
            'details': details,
            'type': 'Azure CycleCloud',
            'rating': md['rating'],
            'object_id': f['resource_id'],
            'object_meta': '',
        })
    return issues
