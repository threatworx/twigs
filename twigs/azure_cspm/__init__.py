"""twigs azure-cspm: Azure cloud security posture checks.

One asset is reported per Azure subscription (asset id = subscription id), plus one
asset per Microsoft Entra tenant for tenant-wide identity findings (asset id = tenant id).
"""
import logging
from collections import OrderedDict

from .cis import BENCHMARK, mapping
from .core import CHECKS, SEVERITY, low
from .standards_data import CONTROLS

ISSUE_TYPE = 'Azure CSPM'


def _controls(chk):
    """One line per standard with the controls that relate to the check."""
    lines = ["Microsoft cloud security benchmark: %s" % ', '.join(chk.mcsb)]
    if mapping(chk.id):
        lines.append("%s: %s" % (BENCHMARK, mapping(chk.id)))
    return lines + ["%s: %s" % item for item in CONTROLS.get(chk.id, {}).items()]


def _details(chk, findings, scope_line):
    d = "Category: %s\n\n" % chk.service
    d += scope_line + "\n\n"
    d += "Resource: %s\n\n" % findings[0].resource_id
    d += "Description: %s\n\n" % chk.description
    d += "Related controls:\n%s\n\n" % '\n'.join(_controls(chk))
    d += "Rationale: %s\n\n" % chk.rationale
    d += "Findings:\n%s\n\n" % '\n'.join(sorted(set(f.details for f in findings)))
    d += "Remediation: %s\n\n" % chk.remediation
    if chk.references:
        d += "References:\n%s\n\n" % '\n'.join(chk.references)
    d += "Severity: %s\n" % SEVERITY[chk.rating]
    return d


def build_issues(findings, asset_id, scope_line):
    """Merge findings per (check, resource) and convert them to twigs config issues."""
    grouped = OrderedDict()
    for chk, f in findings:
        grouped.setdefault((chk.id, low(f.resource_id)), (chk, []))[1].append(f)
    issues = []
    for (cid, object_id), (chk, fs) in grouped.items():
        issues.append({
            'twc_id': chk.id,
            'twc_title': chk.title,
            'asset_id': asset_id,
            'type': ISSUE_TYPE,
            'rating': str(chk.rating),
            'object_id': object_id,
            'object_meta': '',
            'details': _details(chk, fs, scope_line),
        })
    return issues


def build_assets(result, handle):
    assets = []
    for sub_id in result.scanned:
        sub = result.subscriptions[sub_id]
        scope = "Subscription: %s (%s)" % (sub['name'], sub_id)
        findings = [(c, f) for c, f in result.findings if c.scope == 'subscription' and f.subscription_id == sub_id]
        asset = {
            'id': sub_id,
            'name': sub['name'],
            'type': 'Azure',
            'owner': handle,
            'products': [],
            'tags': ['Azure', 'CSPM', 'Azure Subscription'],
            'config_issues': build_issues(findings, sub_id, scope),
        }
        if sub_id in result.cyclecloud:
            asset['tags'].append('CycleCloud')
        assets.append(asset)
    for tid, info in result.tenants.items():
        if not info.get('entra'):
            continue
        name = info.get('name') or tid
        findings = [(c, f) for c, f in result.findings if c.scope == 'tenant' and low(f.tenant_id) == tid]
        assets.append({
            'id': tid,
            'name': "%s (Microsoft Entra ID)" % name,
            'type': 'Azure',
            'owner': handle,
            'products': [],
            'tags': ['Azure', 'CSPM', 'Microsoft Entra ID'],
            'config_issues': build_issues(findings, tid, "Tenant: %s (%s)" % (name, tid)),
        })
    return assets


def get_inventory(args):
    from .. import utils
    from . import engine
    wanted = None
    if getattr(args, 'subscriptions', None):
        wanted = [s.strip() for s in args.subscriptions.split(',') if s.strip()]
    logging.info("Running %d Azure CSPM checks using the current Azure CLI login", len(CHECKS))
    result = engine.run(wanted)
    if result is None:
        utils.tw_exit(1)
    if not result.subscriptions:
        logging.error("No Azure subscriptions are visible to the current az login")
        utils.tw_exit(1)
    engine.log_summary(result)
    if not result.scanned:
        logging.error("Azure CSPM checks could not be run for any subscription")
        utils.tw_exit(1)
    args.no_scan = True
    return build_assets(result, args.handle)
