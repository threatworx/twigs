"""Logging and monitoring checks: activity log export, workspace retention, activity log alerts, resource diagnostics."""
from ..core import check, Finding, NotEvaluated, p, g, low, is_true, label, name_of
from .keyvault import has_log_setting

BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/azure-monitor-security-baseline'
SUB_DIAG = '/subscriptions/{sub}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview'
RES_DIAG = '/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview'
WS_ACTIVITY_TABLE = '/tables/AzureActivity?api-version=2022-10-01'
SA_LIFECYCLE = '/managementPolicies/default?api-version=2023-01-01'
ACTIVITY_CONTAINER = 'insights-activity-logs'
MIN_ACTIVITY_LOG_DAYS = 365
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

    def covers(self, sub, operation=None, categories=('administrative',)):
        for conds in self.by_sub.get(low(sub), []):
            cats = [v for f, v, _ in conds if f == 'category']
            ops = [v for f, v, _ in conds if f == 'operationname']
            if cats and not any(c in cats for c in categories):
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


def _alert_check(cid, rating, what, operations, relevant_types, refs_extra=(), categories=('Administrative',)):
    @check(id=cid, service='Logging and Monitoring', rating=rating,
           title='No activity log alert for %s' % what,
           description='The subscription has no enabled activity log alert with an action group for %s (%s).' % (what, ', '.join(operations)),
           rationale='Alerting on these operations gives the security team a chance to react to unauthorised or accidental changes in near real time.',
           remediation='Create an activity log alert at subscription scope for each operation, with an action group that notifies the security team: az monitor activity-log alert create --scope /subscriptions/<id> --condition category=%s and operationName=<operation> --action-group <ag>' % categories[0],
           references=['https://learn.microsoft.com/azure/azure-monitor/alerts/alerts-create-activity-log-alert-rule', BASELINE] + list(refs_extra),
           mcsb=['LT-1'])
    def fn(inv):
        alerts = _alerts(inv)
        for sub in inv.sub_ids:
            if relevant_types and not inv.has_type(sub, *relevant_types):
                continue
            missing = [op for op in operations if not alerts.covers(sub, op, [low(c) for c in categories])]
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
        if not alerts.covers(sub, None, ('servicehealth',)):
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
    'microsoft.eventhub/namespaces': 'Event Hubs namespace',
    'microsoft.servicebus/namespaces': 'Service Bus namespace',
    'microsoft.logic/workflows': 'Logic App',
    'microsoft.search/searchservices': 'AI Search service',
    'microsoft.machinelearningservices/workspaces': 'Machine Learning workspace',
    'microsoft.databricks/workspaces': 'Databricks workspace',
    'microsoft.web/sites': 'App Service app',
    'microsoft.batch/batchaccounts': 'Batch account',
    'microsoft.devices/iothubs': 'IoT hub',
    'microsoft.signalrservice/signalr': 'SignalR service',
    'microsoft.signalrservice/webpubsub': 'Web PubSub service',
}


@check(id='azure-cspm-logging-010', service='Logging and Monitoring', rating=2,
       title='Resource logs are not collected for a security relevant service',
       description='No diagnostic setting sends resource logs for this resource (network gateways and firewalls, API Management, AKS, App Service, AI, messaging, data and IoT services). SQL auditing and Key Vault logging have their own checks.',
       rationale='These services sit at trust boundaries or handle business data. Their logs (requests, blocked traffic, sessions, sign-ins, operations) are key evidence for detection and investigation.',
       remediation='Create a diagnostic setting on the resource that sends the "allLogs" or "audit" category group to a Log Analytics workspace.',
       references=['https://learn.microsoft.com/azure/azure-monitor/essentials/diagnostic-settings', BASELINE],
       mcsb=['LT-3'])
def resource_diagnostics(inv):
    resources = []
    for t in DIAG_TYPES:
        for r in inv.resources(t):
            if t == 'microsoft.cdn/profiles' and 'frontdoor' not in low(g(r, 'sku.name')):
                continue
            if t == 'microsoft.databricks/workspaces' and low(g(r, 'sku.name')) not in ('', 'premium'):
                continue   # diagnostic logs need the Premium plan
            if t == 'microsoft.machinelearningservices/workspaces' and low(r.get('kind')) == 'project':
                continue   # logs are configured on the hub
            resources.append(r)
    for r, body in inv.children(resources, RES_DIAG):
        if not has_log_setting((body or {}).get('value')):
            yield Finding(r['id'], "%s %s has no diagnostic setting exporting logs" % (DIAG_TYPES.get(low(r.get('type')), r.get('type')), label(r)))


# Azure Policy expects category Administrative for these operations; alert rules using Security are accepted as well.
_alert_check('azure-cspm-logging-011', 2, 'security solution and security policy changes',
             ['Microsoft.Security/securitySolutions/write', 'Microsoft.Security/securitySolutions/delete',
              'Microsoft.Security/policies/write'], None, categories=('Administrative', 'Security'))


# --------------------------------------------------------------------------
# Activity log retention
# --------------------------------------------------------------------------
def lifecycle_delete_days(policy):
    """Days after which a storage lifecycle policy deletes exported activity logs (append blobs), None = never."""
    days = []
    for rule in p(policy, 'policy.rules') or []:
        if rule.get('enabled') is False:
            continue
        types = [low(t) for t in g(rule, 'definition.filters.blobTypes') or []]
        if types and 'appendblob' not in types:
            continue
        prefixes = [low(x) for x in g(rule, 'definition.filters.prefixMatch') or []]
        if prefixes and not any(x.startswith(ACTIVITY_CONTAINER) or ACTIVITY_CONTAINER.startswith(x) for x in prefixes):
            continue
        delete = g(rule, 'definition.actions.baseBlob.delete') or {}
        for key in ('daysAfterModificationGreaterThan', 'daysAfterCreationGreaterThan'):
            if delete.get(key) is not None:
                days.append(int(delete[key]))
    return min(days) if days else None


def _export_retention(inv, setting):
    """[(destination, days kept)] for one diagnostic setting. days: int, 'forever' or None (cannot be determined)."""
    out = []
    ws, sa = p(setting, 'workspaceId'), p(setting, 'storageAccountId')
    if ws:
        name = 'Log Analytics workspace ' + name_of(ws)
        try:
            table = inv.get(ws + WS_ACTIVITY_TABLE) or {}
            days = p(table, 'totalRetentionInDays') or p(table, 'retentionInDays')
            out.append((name, int(days) if days else None))
        except NotEvaluated:
            out.append((name, None))
    if sa:
        name = 'storage account ' + name_of(sa)
        known = set(low(x['id']) for x in inv.resources('microsoft.storage/storageaccounts'))
        try:
            if low(sa) not in known:
                out.append((name, None))   # outside the scanned subscriptions, or deleted
            else:
                out.append((name, lifecycle_delete_days(inv.get_optional(sa + SA_LIFECYCLE)) or 'forever'))
        except NotEvaluated:
            out.append((name, None))
    if p(setting, 'eventHubAuthorizationRuleId'):
        out.append(('event hub (retention is set in the receiving system)', None))
    if p(setting, 'marketplacePartnerId'):
        out.append(('partner solution (retention is set in the receiving system)', None))
    return out


@check(id='azure-cspm-logging-012', service='Logging and Monitoring', rating=2,
       title='Activity log is kept for less than one year',
       description='The subscription activity log is exported, but no destination keeps it for at least %d days.' % MIN_ACTIVITY_LOG_DAYS,
       rationale='Intrusions are often discovered months after they start. Without a year of activity log history it may be impossible to establish who changed what, and when.',
       remediation='Raise total retention of the activity log table: az monitor log-analytics workspace table update -g <rg> --workspace-name <ws> -n AzureActivity --total-retention-time 365. Or also export the log to a storage account without a lifecycle rule that deletes it earlier.',
       references=['https://learn.microsoft.com/azure/azure-monitor/logs/data-retention-configure',
                   'https://learn.microsoft.com/azure/azure-monitor/essentials/activity-log', BASELINE],
       mcsb=['LT-6'])
def activity_log_retention(inv):
    for sub, settings in inv.per_subscription(SUB_DIAG):
        exports = [s for s in settings if has_log_setting([s])]
        if not exports:
            continue   # reported by azure-cspm-logging-001
        kept = [x for s in exports for x in _export_retention(inv, s)]
        if any(d == 'forever' or (d is not None and d >= MIN_ACTIVITY_LOG_DAYS) for _, d in kept):
            continue
        unknown = [name for name, d in kept if d is None]
        if unknown or not kept:
            inv.skip("subscription %s: activity log retention could not be determined for %s"
                     % (inv.sub_name(sub), ', '.join(unknown) or 'its export destination'))
            continue
        yield Finding(_sub_id(sub), "Subscription %s activity log retention: %s"
                      % (inv.sub_name(sub), ', '.join('%s %d days' % x for x in kept)))


# --------------------------------------------------------------------------
# Alerts on new compute and quota (activity log alerts or Log Analytics query rules)
# --------------------------------------------------------------------------
QUERY_RULES = 'microsoft.insights/scheduledqueryrules'


def _query_rule_covers(inv, sub, operation):
    """An enabled Log Analytics alert rule, on a workspace that receives this subscription's activity log, queries the operation."""
    rules = [r for r in inv.resources(QUERY_RULES) if p(r, 'enabled') is not False and p(r, 'actions.actionGroups')]
    if not rules:
        return False
    workspaces = set(low(p(s, 'workspaceId')) for s in inv.get_list(SUB_DIAG.format(sub=sub)) if has_log_setting([s]) and p(s, 'workspaceId'))
    for r in rules:
        if not workspaces & set(low(x) for x in p(r, 'scopes') or []):
            continue
        text = ' '.join(low(c.get('query')) for c in p(r, 'criteria.allOf') or [])
        if 'azureactivity' in text and operation.lower() in text:
            return True
    return False


def _abuse_alert_check(cid, what, operations, rationale, remediation):
    @check(id=cid, service='Logging and Monitoring', rating=2,
           title='No alert for %s' % what,
           description='Neither an activity log alert nor a Log Analytics alert rule with an action group covers %s (%s).' % (what, ', '.join(operations)),
           rationale=rationale, remediation=remediation,
           references=['https://learn.microsoft.com/azure/azure-monitor/alerts/alerts-create-activity-log-alert-rule',
                       'https://learn.microsoft.com/azure/azure-monitor/alerts/alerts-create-log-alert-rule'],
           mcsb=['LT-1', 'IR-3'])
    def fn(inv):
        alerts = _alerts(inv)
        for sub in inv.sub_ids:
            missing = [op for op in operations if not alerts.covers(sub, op)]
            try:
                missing = [op for op in missing if not _query_rule_covers(inv, sub, op)]
            except NotEvaluated as e:
                inv.skip("subscription %s: %s" % (inv.sub_name(sub), str(e)))
                continue
            if missing:
                yield Finding(_sub_id(sub), "Subscription %s has no alert for: %s" % (inv.sub_name(sub), ', '.join(missing)))
    fn.__name__ = 'alert_' + cid.replace('-', '_')


_abuse_alert_check('azure-cspm-logging-013', 'new virtual machines',
                   ['Microsoft.Compute/virtualMachines/write', 'Microsoft.Compute/virtualMachineScaleSets/write'],
                   'Machines created by an attacker cost money from the first minute. An alert finds them in minutes; a scan or an invoice takes much longer.',
                   'Create an activity log alert for each operation, with an action group that notifies the security team. Where CycleCloud or other autoscaling creates machines all day, send the activity log to Log Analytics and use a query alert that leaves out the known identity and regions, for example: AzureActivity | where OperationNameValue in~ ("Microsoft.Compute/virtualMachines/write", "Microsoft.Compute/virtualMachineScaleSets/write") and Caller != "<CycleCloud identity>"')
_abuse_alert_check('azure-cspm-logging-014', 'quota changes', ['Microsoft.Quota/quotas/write'],
                   'A quota increase is often the first step before mining starts, and legitimate ones are rare, so the alert is useful and quiet.',
                   'Create an activity log alert at subscription scope for this operation, with an action group that notifies the security team.')
