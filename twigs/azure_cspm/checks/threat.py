"""Early signs of subscription abuse, such as crypto mining with stolen access.

Unlike the other packs, these checks look at what changed recently (LOOKBACK_DAYS), so a finding
closes by itself once the change is older than that. They need no history kept between scans.

Resource group names and tags are not trusted on their own, because an attacker can choose them:
managed resource groups are matched against the AKS clusters and Databricks workspaces that own them.
"""
import datetime
import re
from urllib.parse import quote

from ..core import check, Finding, NotEvaluated, p, g, low, label, sub_of, rg_of, name_of, parse_time
from .compute import VM, VMSS, cc_cluster, is_cc_server

SERVICE = 'Threat Detection'
LOOKBACK_DAYS = 7
BASELINE_DAYS = 30          # activity log history used to decide whether an identity is new
MAX_EVENT_PAGES = 100
INCIDENT_DOC = 'https://learn.microsoft.com/security/benchmark/azure/mcsb-v2-incident-response'
ACTIVITY_DOC = 'https://learn.microsoft.com/azure/azure-monitor/essentials/activity-log'
EVENTS = '/subscriptions/%s/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter=%s&$select=%s'
EVENT_FIELDS = 'caller,claims,eventTimestamp,operationName,resourceId,status,httpRequest'
VNETS_CREATED = "/subscriptions/{sub}/resources?api-version=2021-04-01&$expand=createdTime&$filter=" + quote(
    "resourceType eq 'Microsoft.Network/virtualNetworks'")
# GPU (N series) and HPC (H series) sizes, e.g. Standard_NC24ads_A100_v4, Standard_HB120rs_v3
GPU_HPC_SIZE = re.compile(r'^standard_(h|hb|hc|hx|nc|ncc|nd|ng|np|nv)\d', re.IGNORECASE)
COMPUTE_WRITES = ('microsoft.compute/virtualmachines/write', 'microsoft.compute/virtualmachinescalesets/write')
QUOTA_WRITES = ('microsoft.quota/quotas/write', 'microsoft.capacity/resourceproviders/locations/servicelimits/write')
MONITORING_OFF = {
    'microsoft.security/pricings/delete': ('Microsoft.Security', 'Defender plan removed'),
    'microsoft.security/pricings/write': ('Microsoft.Security', 'Defender plan changed, now on the Free tier'),
    'microsoft.security/alertssuppressionrules/write': ('Microsoft.Security', 'Defender alert suppression rule added'),
    'microsoft.insights/diagnosticsettings/delete': ('Microsoft.Insights', 'log export deleted'),
    'microsoft.insights/activitylogalerts/delete': ('Microsoft.Insights', 'activity log alert deleted'),
    'microsoft.operationalinsights/workspaces/delete': ('Microsoft.OperationalInsights', 'Log Analytics workspace deleted'),
    'microsoft.authorization/policyassignments/delete': ('Microsoft.Authorization', 'policy assignment deleted'),
    'microsoft.authorization/locks/delete': ('Microsoft.Authorization', 'resource lock deleted'),
    'microsoft.consumption/budgets/delete': ('Microsoft.Consumption', 'cost budget deleted'),
}


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _now(inv):
    """One timestamp for the whole tenant scan, so cached queries stay consistent."""
    if 'threat_now' not in inv._cache:
        inv._cache['threat_now'] = (True, datetime.datetime.utcnow().replace(microsecond=0))
    return inv._cache['threat_now'][1]


def _recent(inv, when):
    return when is not None and when >= _now(inv) - datetime.timedelta(days=LOOKBACK_DAYS)


def _day(when):
    return when.strftime('%Y-%m-%d %H:%M UTC')


def _events(inv, sub, provider, days):
    """(activity log events newest first, complete?) for one resource provider."""
    end = _now(inv)
    flt = "eventTimestamp ge '%sZ' and eventTimestamp le '%sZ' and resourceProvider eq '%s'" % (
        (end - datetime.timedelta(days=days)).isoformat(), end.isoformat(), provider)
    url = EVENTS % (sub, quote(flt), EVENT_FIELDS)
    items, pages = [], 0
    while url and pages < MAX_EVENT_PAGES:
        body = inv.get(url) or {}
        items.extend(body.get('value') or [])
        url = body.get('nextLink')
        pages += 1
    return items, not url


def _operation(ev):
    return low(g(ev, 'operationName.value'))


def _succeeded(ev):
    return low(g(ev, 'status.value')) in ('succeeded', 'success')


def _when(ev):
    return parse_time(ev.get('eventTimestamp'))


def _caller(ev):
    claims = ev.get('claims') or {}
    return ev.get('caller') or claims.get('appid') or 'unknown identity'


def _origin(ev):
    ip = g(ev, 'httpRequest.clientIpAddress') or (ev.get('claims') or {}).get('ipaddr')
    return " from %s" % ip if ip else ''


def _per_sub_events(inv, provider, days):
    for sub in inv.sub_ids:
        try:
            items, complete = _events(inv, sub, provider, days)
        except NotEvaluated as e:
            inv.skip("subscription %s: activity log: %s" % (inv.sub_name(sub), str(e)))
            continue
        yield sub, items, complete


def _managed_groups(inv):
    """(subscription, resource group) pairs that really belong to an AKS cluster or Databricks workspace."""
    out = set()
    for c in inv.resources('microsoft.containerservice/managedclusters'):
        if p(c, 'nodeResourceGroup'):
            out.add((sub_of(c['id']), low(p(c, 'nodeResourceGroup'))))
    for w in inv.resources('microsoft.databricks/workspaces'):
        mrg = p(w, 'managedResourceGroupId')
        if mrg:
            out.add((sub_of(mrg), rg_of(mrg)))
    return out


def _size(r):
    return p(r, 'hardwareProfile.vmSize') or g(r, 'sku.name') or ''


def _compute(inv):
    """[(resource, kind, created)] for VMs and scale sets."""
    return ([(r, 'VM', parse_time(p(r, 'timeCreated'))) for r in inv.resources(VM)]
            + [(r, 'Scale set', parse_time(p(r, 'timeCreated'))) for r in inv.resources(VMSS)])


# --------------------------------------------------------------------------
# new compute
# --------------------------------------------------------------------------
@check(id='azure-cspm-threat-001', service=SERVICE, rating=4,
       title='New GPU or HPC machine outside a CycleCloud cluster',
       description='A GPU or HPC size VM or scale set was created in the last %d days, and it does not belong to a CycleCloud cluster, AKS cluster or Databricks workspace.' % LOOKBACK_DAYS,
       rationale='Attackers with stolen Azure access usually create the largest GPU or HPC machines the quota allows and mine cryptocurrency on them. Finding these machines within hours instead of at the next invoice greatly reduces the cost.',
       remediation='Ask the team that owns the subscription whether they created it. If nobody did: stop and isolate the machine but keep its disks as evidence, look up who created it in the activity log, disable that identity and rotate its credentials, then look for other changes it made. If it is legitimate, accept the finding.',
       references=[INCIDENT_DOC, ACTIVITY_DOC],
       mcsb=['LT-1', 'IR-3'])
def new_gpu_compute(inv):
    managed = _managed_groups(inv)
    for r, kind, created in _compute(inv):
        if not _recent(inv, created) or not GPU_HPC_SIZE.match(_size(r)):
            continue
        if cc_cluster(r) or is_cc_server(r) or (sub_of(r['id']), rg_of(r['id'])) in managed:
            continue
        count = " with %s instance(s)" % g(r, 'sku.capacity') if kind == 'Scale set' and g(r, 'sku.capacity') is not None else ''
        yield Finding(r['id'], "%s %s: size %s%s in %s, created %s" % (kind, label(r), _size(r), count, r.get('location'), _day(created)))


@check(id='azure-cspm-threat-002', service=SERVICE, rating=4,
       title='New compute in a region the subscription did not use before',
       description='VMs or scale sets were created in the last %d days in a region where the subscription has no older VM, scale set or virtual network. CycleCloud nodes are included.' % LOOKBACK_DAYS,
       rationale='Attackers spread mining machines over unused regions, because each region has its own quota and nobody is watching it.',
       remediation='Confirm that the new region was planned. If not, treat it as a compromise: stop the machines, keep their disks, find and disable the identity that created them, and check every other region. Then limit regions with the "Allowed locations" policy.',
       references=[INCIDENT_DOC, 'https://learn.microsoft.com/azure/governance/policy/samples/built-in-policies'],
       mcsb=['LT-1', 'IR-3'])
def new_region(inv):
    old, new = {}, {}
    for r, kind, created in _compute(inv):
        sub, region = sub_of(r['id']), low(r.get('location'))
        if _recent(inv, created):
            new.setdefault(sub, {}).setdefault(region, []).append((r, kind, created))
        else:
            old.setdefault(sub, set()).add(region)
    candidates = [s for s in inv.sub_ids if set(new.get(s, {})) - old.get(s, set())]
    # clusters that scale to zero leave no old machines behind, but their virtual network stays
    for sub, vnets in inv.per_subscription(VNETS_CREATED, candidates):
        known = set(old.get(sub, set()))
        known.update(low(v.get('location')) for v in vnets if not _recent(inv, parse_time(v.get('createdTime'))))
        for region, items in sorted(new[sub].items()):
            if region in known:
                continue
            names = ', '.join(sorted("%s %s (%s)" % (kind, r.get('name'), _size(r) or 'unknown size') for r, kind, _ in items)[:10])
            yield Finding('/subscriptions/%s/providers/Microsoft.Compute/locations/%s' % (sub, region),
                          "Region %s: %d new machine(s) or scale set(s) since %s: %s"
                          % (region, len(items), _day(min(c for _, _, c in items)), names))


@check(id='azure-cspm-threat-003', service=SERVICE, rating=4,
       title='VMs created or changed by a new identity',
       description='An identity that had not created or changed any VM or scale set earlier in the last %d days did so in the last %d days.' % (BASELINE_DAYS, LOOKBACK_DAYS),
       rationale='Compute is normally managed by a few known people and services, such as the CycleCloud identity or a deployment pipeline. Someone new doing it can be the first visible sign of stolen credentials.',
       remediation='Check with the owner of the identity that it was them, and whether the source address makes sense. If not, disable the identity, revoke its sessions, rotate its credentials and review everything it did in the activity log.',
       references=[ACTIVITY_DOC, INCIDENT_DOC],
       mcsb=['LT-1', 'LT-2'])
def new_compute_identity(inv):
    managed = _managed_groups(inv)
    for sub, events, complete in _per_sub_events(inv, 'Microsoft.Compute', BASELINE_DAYS):
        if not complete:
            inv.skip("subscription %s: the activity log is too large to tell which identities are new" % inv.sub_name(sub))
            continue
        before, after = set(), {}
        for ev in events:
            if _operation(ev) not in COMPUTE_WRITES or not _succeeded(ev) or (sub, rg_of(ev.get('resourceId'))) in managed:
                continue
            if _recent(inv, _when(ev)):
                after.setdefault(low(_caller(ev)), []).append(ev)
            else:
                before.add(low(_caller(ev)))
        for who, evs in sorted(after.items()):
            if who in before:
                continue
            first = min(evs, key=_when)
            targets = sorted(set(name_of(e.get('resourceId')) for e in evs))
            yield Finding('/subscriptions/%s/activity/identities/%s' % (sub, who.replace('/', '_')),
                          "%s%s created or changed %d machine(s) since %s: %s%s"
                          % (_caller(first), _origin(first), len(targets), _day(_when(first)), ', '.join(targets[:10]),
                             ' ...' if len(targets) > 10 else ''))


# --------------------------------------------------------------------------
# preparation and cover-up
# --------------------------------------------------------------------------
@check(id='azure-cspm-threat-004', service=SERVICE, rating=3,
       title='Privileged role assigned recently',
       description='Owner, Contributor, User Access Administrator or Role Based Access Control Administrator was assigned in the last %d days.' % LOOKBACK_DAYS,
       rationale='After getting in, attackers give a second identity privileged access so they can return after the first one is blocked.',
       remediation='Confirm that the assignment was requested and is still needed. If not, remove it, then investigate the identity that created it as well as the one that received it.',
       references=['https://learn.microsoft.com/azure/role-based-access-control/change-history-report', INCIDENT_DOC],
       mcsb=['PA-1', 'LT-2'])
def new_privileged_roles(inv):
    from .governance import PRIVILEGED, _assignments, _role_guid, _sub_for
    for a in _assignments(inv):
        role, created = PRIVILEGED.get(_role_guid(a)), parse_time(p(a, 'createdOn'))
        if role and _recent(inv, created):
            for sub in _sub_for(inv, a):
                yield Finding(a['id'], "%s on %s assigned to %s %s by %s on %s"
                              % (role, p(a, 'scope'), p(a, 'principalType') or 'principal', p(a, 'principalId'),
                                 p(a, 'createdBy') or 'an unknown identity', _day(created)), subscription_id=sub)


@check(id='azure-cspm-threat-005', service=SERVICE, rating=3,
       title='Quota increase requested recently',
       description='A quota change was submitted in the last %d days. Requests made only through a support ticket are not visible here.' % LOOKBACK_DAYS,
       rationale='Quota limits how many machines an attacker can run, so raising it is often their first step. A request nobody recognises gives early warning, before the machines appear.',
       remediation='Confirm who asked for the change and why. If nobody did, lower the quota again and investigate the identity that made the request.',
       references=['https://learn.microsoft.com/azure/quotas/quotas-overview', ACTIVITY_DOC],
       mcsb=['LT-2', 'GS-2'])
def quota_requests(inv):
    for provider in ('Microsoft.Quota', 'Microsoft.Capacity'):
        for sub, events, complete in _per_sub_events(inv, provider, LOOKBACK_DAYS):
            for ev in events:
                # any outcome counts: a refused or pending request is just as interesting
                if _operation(ev) in QUOTA_WRITES:
                    yield Finding(ev.get('resourceId') or '/subscriptions/' + sub, "%s%s requested a change of %s on %s"
                                  % (_caller(ev), _origin(ev), name_of(ev.get('resourceId')), _day(_when(ev))), subscription_id=sub)


@check(id='azure-cspm-threat-006', service=SERVICE, rating=4,
       title='Security monitoring or guardrail removed recently',
       description='In the last %d days someone turned off a Defender plan, added an alert suppression rule, or deleted a log export, activity log alert, Log Analytics workspace, policy assignment, resource lock or budget.' % LOOKBACK_DAYS,
       rationale='Attackers remove monitoring and limits so that their activity is not noticed or blocked.',
       remediation='Confirm that the change was planned. If not, restore the setting, investigate the identity that made the change, and review what happened while monitoring was off.',
       references=[ACTIVITY_DOC, INCIDENT_DOC],
       mcsb=['LT-1', 'LT-3'])
def monitoring_removed(inv):
    from .defender import _pricings
    for provider in sorted(set(x[0] for x in MONITORING_OFF.values())):
        for sub, events, complete in _per_sub_events(inv, provider, LOOKBACK_DAYS):
            if not complete:
                inv.skip("subscription %s: the %s activity log is too large to read completely" % (inv.sub_name(sub), provider))
            for ev in events:
                op = _operation(ev)
                if op not in MONITORING_OFF or not _succeeded(ev):
                    continue
                target = ev.get('resourceId') or '/subscriptions/' + sub
                if op == 'microsoft.security/pricings/write':
                    try:   # the event does not say what changed: compare with the plan as it is now
                        tier = p(_pricings(inv, sub).get(low(name_of(target)), {}), 'pricingTier')
                    except NotEvaluated as e:
                        inv.skip("subscription %s: Defender plans: %s" % (inv.sub_name(sub), str(e)))
                        continue
                    if low(tier) != 'free':
                        continue
                yield Finding(target, "%s: %s, by %s%s on %s"
                              % (MONITORING_OFF[op][1], name_of(target), _caller(ev), _origin(ev), _day(_when(ev))), subscription_id=sub)
