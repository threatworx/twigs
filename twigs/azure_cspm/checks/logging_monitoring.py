"""Logging and monitoring checks: activity log export, workspace retention, activity log alerts, resource diagnostics."""
from ..core import check, Finding, p, g, low, is_true, label
from .keyvault import has_log_setting

BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/azure-monitor-security-baseline'
SUB_DIAG = '/subscriptions/{sub}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview'
RES_DIAG = '/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview'
REQUIRED_CATEGORIES = ('administrative', 'security', 'policy', 'alert')


def _sub_id(sub):
    return '/subscriptions/' + sub


def _enabled_categories(settings):
    cats = set()
    for s in settings or []:
        for log in p(s, 'logs') or []:
            if is_true(log.get('enabled')):
                if low(log.get('categoryGroup')) in ('alllogs', 'audit') and not log.get('category'):
                    cats.update(REQUIRED_CATEGORIES)
                cats.add(low(log.get('category')))
    return cats


@check(id='azure-cspm-logging-001', service='Logging and Monitoring', rating=3,
       title='Subscription activity log is not exported',
       description='No diagnostic setting exports the subscription activity log to a Log Analytics workspace, storage account or event hub.',
       rationale='The activity log records every control plane change (who created, changed or deleted what). Azure keeps it only 90 days and it cannot be correlated or alerted on centrally unless exported.',
       remediation='Create a subscription diagnostic setting that sends all activity log categories to a central Log Analytics workspace: az monitor diagnostic-settings subscription create ...',
       references=['https://learn.microsoft.com/azure/azure-monitor/essentials/activity-log', BASELINE],
       mcsb=['LT-3', 'LT-5'])
def activity_log_export(inv):
    for sub, settings in inv.per_subscription(SUB_DIAG):
        if not has_log_setting(settings):
            yield Finding(_sub_id(sub), "Subscription %s has no activity log diagnostic setting" % inv.sub_name(sub))


@check(id='azure-cspm-logging-002', service='Logging and Monitoring', rating=2,
       title='Activity log export is missing security relevant categories',
       description='The subscription activity log is exported, but not all of the Administrative, Security, Policy and Alert categories are included.',
       rationale='Each of these categories carries events needed to investigate configuration changes and security alerts.',
       remediation='Edit the subscription diagnostic setting to include the Administrative, Security, Policy and Alert categories (or all categories).',
       references=['https://learn.microsoft.com/azure/azure-monitor/essentials/activity-log-schema', BASELINE],
       mcsb=['LT-3'])
def activity_log_categories(inv):
    for sub, settings in inv.per_subscription(SUB_DIAG):
        if not has_log_setting(settings):
            continue
        missing = [c for c in REQUIRED_CATEGORIES if c not in _enabled_categories(settings)]
        if missing:
            yield Finding(_sub_id(sub), "Subscription %s activity log export does not include: %s" % (inv.sub_name(sub), ', '.join(m.capitalize() for m in missing)))


@check(id='azure-cspm-logging-003', service='Logging and Monitoring', rating=1,
       title='Log Analytics workspace retains data for less than 90 days',
       description='The default data retention of the Log Analytics workspace is shorter than 90 days.',
       rationale='Security investigations frequently need logs older than a month.',
       remediation='Increase workspace retention to at least 90 days (or archive to long-term retention): az monitor log-analytics workspace update -n <ws> -g <rg> --retention-time 90',
       references=['https://learn.microsoft.com/azure/azure-monitor/logs/data-retention-configure', BASELINE],
       mcsb=['LT-6'])
def workspace_retention(inv):
    for ws in inv.resources('microsoft.operationalinsights/workspaces'):
        days = p(ws, 'retentionInDays')
        if days is not None and int(days) < 90:
            yield Finding(ws['id'], "%s retains data for %s days" % (label(ws), days))


# --------------------------------------------------------------------------
# Activity log alerts
# --------------------------------------------------------------------------
def _conditions(cond):
    """Flatten allOf / anyOf leaf conditions into (field, value) pairs."""
    out = []
    for leaf in (cond or {}).get('allOf') or []:
        if leaf.get('anyOf'):
            for sub in leaf.get('anyOf') or []:
                out.append((low(sub.get('field')), low(sub.get('equals')), True))
        else:
            out.append((low(leaf.get('field')), low(leaf.get('equals')), False))
    return out


class _Alerts(object):
    def __init__(self, inv):
        self.by_sub = {}
        for a in inv.resources('microsoft.insights/activitylogalerts'):
            if p(a, 'enabled') is False or not p(a, 'actions.actionGroups'):
                continue
            conds = _conditions(p(a, 'condition'))
            for scope in p(a, 'scopes') or []:
                parts = low(scope).strip('/').split('/')
                if len(parts) == 2 and parts[0] == 'subscriptions':
                    self.by_sub.setdefault(parts[1], []).append(conds)

    def covers(self, sub, operation=None, category='administrative'):
        for conds in self.by_sub.get(low(sub), []):
            cats = [v for f, v, _ in conds if f == 'category']
            ops = [v for f, v, _ in conds if f == 'operationname']
            if cats and category not in cats:
                continue
            if operation is None:
                if cats:
                    return True
                continue
            if not ops or operation.lower() in ops:
                return True
        return False


def _alerts(inv):
    if 'alerts' not in inv._cache:
        inv._cache['alerts'] = (True, _Alerts(inv))
    return inv._cache['alerts'][1]


def _alert_check(cid, rating, what, operations, relevant_types, refs_extra=()):
    @check(id=cid, service='Logging and Monitoring', rating=rating,
           title='No activity log alert for %s' % what,
           description='The subscription has no enabled activity log alert with an action group for %s (%s).' % (what, ', '.join(operations)),
           rationale='Alerting on these operations gives the security team a chance to react to unauthorised or accidental changes in near real time.',
           remediation='Create an activity log alert at subscription scope for each operation, with an action group that notifies the security team: az monitor activity-log alert create --scope /subscriptions/<id> --condition category=Administrative and operationName=<operation> --action-group <ag>',
           references=['https://learn.microsoft.com/azure/azure-monitor/alerts/alerts-create-activity-log-alert-rule', BASELINE] + list(refs_extra),
           mcsb=['LT-1'])
    def fn(inv):
        alerts = _alerts(inv)
        for sub in inv.sub_ids:
            if relevant_types and not inv.has_type(sub, *relevant_types):
                continue
            missing = [op for op in operations if not alerts.covers(sub, op)]
            if missing:
                yield Finding(_sub_id(sub), "Subscription %s has no alert for: %s" % (inv.sub_name(sub), ', '.join(missing)))
    fn.__name__ = 'alert_' + cid.replace('-', '_')
    return fn


_alert_check('azure-cspm-logging-004', 2, 'policy assignment changes',
             ['Microsoft.Authorization/policyAssignments/write', 'Microsoft.Authorization/policyAssignments/delete'], None)
_alert_check('azure-cspm-logging-005', 2, 'network security group changes',
             ['Microsoft.Network/networkSecurityGroups/write', 'Microsoft.Network/networkSecurityGroups/delete',
              'Microsoft.Network/networkSecurityGroups/securityRules/write', 'Microsoft.Network/networkSecurityGroups/securityRules/delete'],
             ['microsoft.network/networksecuritygroups'])
_alert_check('azure-cspm-logging-006', 2, 'role assignment changes',
             ['Microsoft.Authorization/roleAssignments/write', 'Microsoft.Authorization/roleAssignments/delete'], None)
_alert_check('azure-cspm-logging-007', 2, 'SQL server firewall rule changes',
             ['Microsoft.Sql/servers/firewallRules/write', 'Microsoft.Sql/servers/firewallRules/delete'],
             ['microsoft.sql/servers'])
_alert_check('azure-cspm-logging-008', 1, 'public IP address changes',
             ['Microsoft.Network/publicIPAddresses/write', 'Microsoft.Network/publicIPAddresses/delete'],
             ['microsoft.network/publicipaddresses'])


@check(id='azure-cspm-logging-009', service='Logging and Monitoring', rating=1,
       title='No Service Health alert',
       description='The subscription has no enabled activity log alert with an action group for Service Health events.',
       rationale='Service Health alerts warn about Azure incidents, planned maintenance and security advisories that affect the subscription.',
       remediation='Create a Service Health alert for the subscription with an action group that notifies operations.',
       references=['https://learn.microsoft.com/azure/service-health/alerts-activity-log-service-notifications-portal'],
       mcsb=['IR-2'])
def service_health_alert(inv):
    alerts = _alerts(inv)
    for sub in inv.sub_ids:
        if not alerts.covers(sub, None, 'servicehealth'):
            yield Finding(_sub_id(sub), "Subscription %s has no Service Health alert" % inv.sub_name(sub))


DIAG_TYPES = {
    'microsoft.network/applicationgateways': 'Application Gateway',
    'microsoft.network/azurefirewalls': 'Azure Firewall',
    'microsoft.network/bastionhosts': 'Azure Bastion',
    'microsoft.network/frontdoors': 'Front Door (classic)',
    'microsoft.cdn/profiles': 'Front Door / CDN profile',
    'microsoft.apimanagement/service': 'API Management',
    'microsoft.containerservice/managedclusters': 'AKS cluster',
    'microsoft.cognitiveservices/accounts': 'Azure AI services account',
}


@check(id='azure-cspm-logging-010', service='Logging and Monitoring', rating=2,
       title='Resource logs are not collected for a security relevant service',
       description='No diagnostic setting sends resource logs for this gateway, firewall, Bastion host, Front Door, API Management service, AKS cluster or Azure AI services account.',
       rationale='These services sit at trust boundaries; their logs (requests, blocked traffic, sessions, control plane audit) are key evidence for detection and investigation.',
       remediation='Create a diagnostic setting on the resource that sends the "allLogs" or "audit" category group to a Log Analytics workspace.',
       references=['https://learn.microsoft.com/azure/azure-monitor/essentials/diagnostic-settings', BASELINE],
       mcsb=['LT-3'])
def resource_diagnostics(inv):
    resources = []
    for t in DIAG_TYPES:
        for r in inv.resources(t):
            if t == 'microsoft.cdn/profiles' and 'frontdoor' not in low(g(r, 'sku.name')):
                continue
            resources.append(r)
    for r, body in inv.children(resources, RES_DIAG):
        if not has_log_setting((body or {}).get('value')):
            yield Finding(r['id'], "%s %s has no diagnostic setting exporting logs" % (DIAG_TYPES.get(low(r.get('type')), r.get('type')), label(r)))
