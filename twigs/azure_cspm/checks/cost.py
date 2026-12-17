"""Cost guardrail checks: budgets, quota headroom on expensive VM families, idle resources."""
import re

from ..core import check, Finding, NotEvaluated, p, low, label
from .compute import cyclecloud

BUDGETS = '/subscriptions/{sub}/providers/Microsoft.Consumption/budgets?api-version=2023-05-01'
USAGES = '/subscriptions/{sub}/providers/Microsoft.Compute/locations/{loc}/usages?api-version=2023-09-01'
# also used by the CycleCloud quota check (azure-cspm-cyclecloud-014)
EXPENSIVE_FAMILY_RE = re.compile(r'^standard(h|hb|hc|hx|nc|nd|nv|ng)[a-z0-9_]*family$', re.IGNORECASE)
MIN_UNUSED_VCPUS = 1000
MAX_USED_PCT = 20


def budget_notifies(budget):
    for n in (p(budget, 'notifications') or {}).values():
        if n.get('enabled') is False or low(n.get('enabled')) == 'false':
            continue
        if n.get('contactEmails') or n.get('contactRoles') or n.get('contactGroups'):
            return True
    return False


@check(id='azure-cspm-cost-001', service='Cost Control', rating=2,
       title='Subscription has no cost budget with alerting',
       description='No Cost Management budget with an enabled notification and recipients exists at subscription scope.',
       rationale='Budgets are the basic control for noticing runaway or unexpected spend (including resources created by an attacker for crypto mining) before the invoice arrives.',
       remediation='Create a monthly subscription budget with notifications at e.g. 80% actual and 100% forecasted spend: az consumption budget create ... (or Cost Management > Budgets in the portal).',
       references=['https://learn.microsoft.com/azure/cost-management-billing/costs/tutorial-acm-create-budgets'],
       mcsb=['GS-2'])
def budgets(inv):
    for sub, items in inv.per_subscription(BUDGETS):
        subs_budgets = [b for b in items if '/resourcegroups/' not in low(b.get('id'))]
        if not any(budget_notifies(b) for b in subs_budgets):
            yield Finding('/subscriptions/' + sub, "Subscription %s has no budget with an enabled notification (%d budget(s) found)"
                          % (inv.sub_name(sub), len(subs_budgets)))


@check(id='azure-cspm-cost-002', service='Cost Control', rating=2,
       title='HPC / GPU vCPU quota far exceeds usage',
       description='In a region where the subscription runs compute, the vCPU quota for an HPC (H, HB, HC, HX) or GPU (NC, ND, NV, NG) family is far above current use (at least %d unused vCPUs and less than %d%% in use).' % (MIN_UNUSED_VCPUS, MAX_USED_PCT),
       rationale='The regional quota is the hard ceiling on how much of these expensive VMs anyone in the subscription (or an attacker with access) can run. Unused headroom on GPU families is a common target for crypto mining.',
       remediation='Compare the quota with peak usage and request a quota decrease for families that are not needed (Quotas > Compute in the portal).',
       references=['https://learn.microsoft.com/azure/quotas/per-vm-quota-requests'],
       mcsb=['GS-2'])
def quota_headroom(inv):
    regions = {}
    cc_regions = cyclecloud(inv).regions   # reported by azure-cspm-cyclecloud-014
    for r in inv.resources('microsoft.compute/virtualmachines', 'microsoft.compute/virtualmachinescalesets'):
        key = (low(r.get('subscriptionId')), low(r.get('location')))
        if key not in cc_regions:
            regions.setdefault(key[0], set()).add(key[1])
    for sub in sorted(regions):
        for loc in sorted(regions[sub]):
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
                if limit <= 0:
                    continue
                if limit - used >= MIN_UNUSED_VCPUS and used * 100.0 / limit < MAX_USED_PCT:
                    yield Finding('/subscriptions/%s/providers/Microsoft.Compute/locations/%s/usages/%s' % (sub, loc, fam),
                                  "Subscription %s, region %s: %s quota %d vCPUs, %d in use"
                                  % (inv.sub_name(sub), loc, (u.get('name') or {}).get('localizedValue') or fam, limit, used))


@check(id='azure-cspm-cost-003', service='Cost Control', rating=1,
       title='Unattached managed disk',
       description='A managed disk is not attached to any VM.',
       rationale='Unattached disks keep incurring cost and often hold copies of data that are no longer governed.',
       remediation='Snapshot (if needed) and delete disks that are no longer used.',
       references=['https://learn.microsoft.com/azure/virtual-machines/disks-find-unattached-portal'],
       mcsb=['AM-3'])
def unattached_disks(inv):
    for d in inv.resources('microsoft.compute/disks'):
        if low(p(d, 'diskState')) == 'unattached' and not d.get('managedBy'):
            yield Finding(d['id'], "%s (%s GB, %s) is unattached" % (label(d), p(d, 'diskSizeGB'), (d.get('sku') or {}).get('name')))


@check(id='azure-cspm-cost-004', service='Cost Control', rating=1,
       title='VM stopped but not deallocated',
       description='The VM is stopped from inside the operating system but not deallocated, so compute charges continue.',
       rationale='Stopped (not deallocated) VMs keep their compute reservation and are billed as if running.',
       remediation='Deallocate the VM (az vm deallocate -n <vm> -g <rg>) or delete it if not needed.',
       references=['https://learn.microsoft.com/azure/virtual-machines/states-billing'],
       mcsb=['AM-3'])
def stopped_vms(inv):
    for vm in inv.resources('microsoft.compute/virtualmachines'):
        state = p(vm, 'extended.instanceView.powerState.code')
        if low(state) == 'powerstate/stopped':
            yield Finding(vm['id'], "%s is stopped but still allocated" % label(vm))
