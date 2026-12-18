"""Microsoft Defender for Cloud checks (plans, security contacts, integrations)."""
from ..core import check, Finding, NotEvaluated, p, low, is_true, name_of

BASELINE = 'https://learn.microsoft.com/azure/defender-for-cloud/defender-for-cloud-introduction'
PRICINGS = '/subscriptions/{sub}/providers/Microsoft.Security/pricings?api-version=2024-01-01'
CONTACTS = '/subscriptions/{sub}/providers/Microsoft.Security/securityContacts?api-version=%s'
SETTINGS = '/subscriptions/{sub}/providers/Microsoft.Security/settings?api-version=2022-05-01'

# (check number, plan name, display name, resource types that make the plan relevant (None = always), rating)
PLANS = [
    (1, 'VirtualMachines', 'Servers', ['microsoft.compute/virtualmachines', 'microsoft.compute/virtualmachinescalesets', 'microsoft.hybridcompute/machines'], 3),
    (2, 'StorageAccounts', 'Storage', ['microsoft.storage/storageaccounts'], 3),
    (3, 'SqlServers', 'Azure SQL Databases', ['microsoft.sql/servers', 'microsoft.sql/managedinstances'], 3),
    (4, 'AppServices', 'App Service', ['microsoft.web/sites'], 2),
    (5, 'KeyVaults', 'Key Vault', ['microsoft.keyvault/vaults'], 3),
    (6, 'Containers', 'Containers', ['microsoft.containerservice/managedclusters', 'microsoft.containerregistry/registries'], 3),
    (7, 'Arm', 'Resource Manager', None, 2),
    (8, 'OpenSourceRelationalDatabases', 'open-source relational databases', ['microsoft.dbforpostgresql/flexibleservers', 'microsoft.dbformysql/flexibleservers'], 2),
    (9, 'CosmosDbs', 'Azure Cosmos DB', ['microsoft.documentdb/databaseaccounts'], 2),
    (10, 'AI', 'AI services', ['microsoft.cognitiveservices/accounts'], 2),
    (11, 'Api', 'APIs', ['microsoft.apimanagement/service'], 2),
]


def _pricings(inv, sub):
    return dict((low(x.get('name')), x) for x in inv.get_list(PRICINGS.format(sub=sub)))


def _plan_check(num, plan, display, types, rating):
    product = 'Defender CSPM' if plan == 'CloudPosture' else 'Defender for ' + display
    @check(id='azure-cspm-defender-%03d' % num, service='Defender for Cloud', rating=rating,
           title='Microsoft %s is not enabled' % product,
           description='The subscription contains resources covered by the %s plan, but the plan is on the Free tier.' % product
           if types else 'The %s plan is on the Free tier for the subscription.' % product,
           rationale='Defender plans provide threat detection and alerts for attacks against these resources; without them, suspicious activity goes unnoticed.',
           remediation='Enable the plan: az security pricing create -n %s --tier standard (review pricing first).' % plan,
           references=[BASELINE, 'https://learn.microsoft.com/azure/defender-for-cloud/connect-azure-subscription'],
           mcsb=['LT-1'])
    def fn(inv):
        for sub in inv.sub_ids:
            if types and not inv.has_type(sub, *types):
                continue
            try:
                pricing = _pricings(inv, sub)
            except NotEvaluated as e:
                inv.skip("subscription %s: %s" % (inv.sub_name(sub), str(e)))
                continue
            entry = pricing.get(plan.lower())
            if entry is None:
                continue  # plan not offered for this subscription
            tier = p(entry, 'pricingTier') or 'Free'
            if low(tier) != 'standard':
                yield Finding('/subscriptions/%s/providers/Microsoft.Security/pricings/%s' % (sub, plan),
                              "Subscription %s: %s is %s" % (inv.sub_name(sub), product, tier))
    fn.__name__ = 'plan_' + plan.lower()
    return fn


for _spec in PLANS:
    _plan_check(*_spec)


def _contacts(inv, sub):
    """Normalised security contact settings: (emails, alert_min_severity or None, owner_notify)."""
    try:
        items = inv.get_list(CONTACTS.format(sub=sub) % '2023-12-01-preview')
    except NotEvaluated:
        items = inv.get_list(CONTACTS.format(sub=sub) % '2020-01-01-preview')
    emails, severity, owners = [], None, False
    order = {'low': 0, 'medium': 1, 'high': 2}
    for c in items:
        if p(c, 'isEnabled') is False:
            continue
        emails.extend(e.strip() for e in (p(c, 'emails') or '').split(';') if e.strip())
        sev = None
        for src in p(c, 'notificationsSources') or []:
            if low(src.get('sourceType')) == 'alert':
                sev = src.get('minimalSeverity') or 'Low'
        if sev is None and low(p(c, 'alertNotifications.state')) == 'on':
            sev = p(c, 'alertNotifications.minimalSeverity') or 'Low'
        if sev is not None and (severity is None or order.get(low(sev), 2) < order.get(low(severity), 2)):
            severity = sev
        roles = [low(r) for r in p(c, 'notificationsByRole.roles') or []]
        if low(p(c, 'notificationsByRole.state')) == 'on' and 'owner' in roles:
            owners = True
    return emails, severity, owners


def _contact_check(fn_body, **meta):
    def fn(inv):
        for sub in inv.sub_ids:
            try:
                info = _contacts(inv, sub)
            except NotEvaluated as e:
                inv.skip("subscription %s: %s" % (inv.sub_name(sub), str(e)))
                continue
            msg = fn_body(*info)
            if msg:
                yield Finding('/subscriptions/%s/providers/Microsoft.Security/securityContacts/default' % sub,
                              "Subscription %s: %s" % (inv.sub_name(sub), msg))
    fn.__name__ = meta['id'].replace('-', '_')
    check(**meta)(fn)


_contact_check(lambda emails, sev, owners: None if emails else 'no security contact email address is configured',
               id='azure-cspm-defender-012', service='Defender for Cloud', rating=3,
               title='No security contact email for Defender for Cloud',
               description='Defender for Cloud has no security contact email address for the subscription.',
               rationale='Without a security contact, Microsoft and Defender for Cloud cannot notify anyone about active attacks or compromised resources.',
               remediation='Set security contact emails (a monitored distribution list): Defender for Cloud > Environment settings > <subscription> > Email notifications.',
               references=['https://learn.microsoft.com/azure/defender-for-cloud/configure-email-notifications'],
               mcsb=['IR-2'])
_contact_check(lambda emails, sev, owners: None if sev is not None and low(sev) in ('low', 'medium')
               else 'alert email notifications are %s' % ('only sent for High severity alerts' if sev else 'disabled'),
               id='azure-cspm-defender-013', service='Defender for Cloud', rating=2,
               title='Defender for Cloud alert notifications are disabled or limited to High severity',
               description='Email notifications for security alerts are off, or only sent for High severity alerts.',
               rationale='Many intrusions first surface as Medium severity alerts; limiting notifications delays response.',
               remediation='Enable alert email notifications with minimum severity Medium (or Low).',
               references=['https://learn.microsoft.com/azure/defender-for-cloud/configure-email-notifications'],
               mcsb=['IR-2'])
_contact_check(lambda emails, sev, owners: None if owners else 'subscription owners are not notified of alerts',
               id='azure-cspm-defender-014', service='Defender for Cloud', rating=1,
               title='Subscription owners are not notified of Defender for Cloud alerts',
               description='Alert notifications are not sent to users with the Owner role on the subscription.',
               rationale='Owners are accountable for the subscription and are often the fastest to act on an alert.',
               remediation='In Email notifications, enable "Notify about alerts with the following severity" for the Owner role.',
               references=['https://learn.microsoft.com/azure/defender-for-cloud/configure-email-notifications'],
               mcsb=['IR-2'])


def _settings(inv, sub):
    return dict((low(s.get('name')), s) for s in inv.get_list(SETTINGS.format(sub=sub)))


@check(id='azure-cspm-defender-015', service='Defender for Cloud', rating=2,
       title='Defender for Endpoint integration is disabled',
       description='Defender for Servers is enabled but its Microsoft Defender for Endpoint integration (WDATP setting) is off.',
       rationale='The integration deploys endpoint detection and response to servers; without it, Defender for Servers lacks on-host threat detection.',
       remediation='Enable the Endpoint protection integration in Defender for Cloud > Environment settings > Defender plans > Servers > Settings.',
       references=['https://learn.microsoft.com/azure/defender-for-cloud/integration-defender-for-endpoint'],
       mcsb=['ES-1'])
def mde_integration(inv):
    for sub in inv.sub_ids:
        try:
            if low(p(_pricings(inv, sub).get('virtualmachines', {}), 'pricingTier')) != 'standard':
                continue
            s = _settings(inv, sub).get('wdatp')
        except NotEvaluated as e:
            inv.skip("subscription %s: %s" % (inv.sub_name(sub), str(e)))
            continue
        if s is not None and not is_true(p(s, 'enabled')):
            yield Finding('/subscriptions/%s/providers/Microsoft.Security/settings/WDATP' % sub,
                          "Subscription %s: Defender for Endpoint integration is disabled" % inv.sub_name(sub))


@check(id='azure-cspm-defender-016', service='Defender for Cloud', rating=1,
       title='Defender for Cloud Apps integration is disabled',
       description='The Microsoft Defender for Cloud Apps integration (MCAS setting) is off for the subscription.',
       rationale='The integration provides session-level visibility and anomaly detection for cloud app usage.',
       remediation='Enable the Defender for Cloud Apps integration in Defender for Cloud > Environment settings > Integrations.',
       references=['https://learn.microsoft.com/defender-cloud-apps/what-is-defender-for-cloud-apps'],
       mcsb=['LT-1'])
def mcas_integration(inv):
    for sub in inv.sub_ids:
        try:
            s = _settings(inv, sub).get('mcas')
        except NotEvaluated as e:
            inv.skip("subscription %s: %s" % (inv.sub_name(sub), str(e)))
            continue
        if s is not None and not is_true(p(s, 'enabled')):
            yield Finding('/subscriptions/%s/providers/Microsoft.Security/settings/MCAS' % sub,
                          "Subscription %s: Defender for Cloud Apps integration is disabled" % inv.sub_name(sub))


_plan_check(17, 'CloudPosture', 'CSPM', None, 1)
_plan_check(18, 'SqlServerVirtualMachines', 'SQL servers on machines',
            ['microsoft.sqlvirtualmachine/sqlvirtualmachines', 'microsoft.azurearcdata/sqlserverinstances'], 3)


# --------------------------------------------------------------------------
# attack paths and vulnerability findings
# --------------------------------------------------------------------------
@check(id='azure-cspm-defender-019', service='Defender for Cloud', rating=2,
       title='No notifications for attack paths',
       description='Microsoft Defender CSPM is enabled, but no security contact is notified by email about attack paths.',
       rationale='An attack path is a combination of weaknesses that leads from the Internet to a sensitive resource. If nobody is told about it, it stays open.',
       remediation='Defender for Cloud > Environment settings > <subscription> > Email notifications: turn on notifications about attack paths, with risk level High or lower.',
       references=['https://learn.microsoft.com/azure/defender-for-cloud/configure-email-notifications'],
       mcsb=['IR-2', 'PV-5'])
def attack_path_notifications(inv):
    for sub in inv.sub_ids:
        try:
            if low(p(_pricings(inv, sub).get('cloudposture', {}), 'pricingTier')) != 'standard':
                continue     # no attack paths; reported by azure-cspm-defender-017
            contacts = inv.get_list(CONTACTS.format(sub=sub) % '2023-12-01-preview')
        except NotEvaluated as e:
            inv.skip("subscription %s: %s" % (inv.sub_name(sub), str(e)))
            continue
        if not any(p(c, 'isEnabled') is not False and low(s.get('sourceType')) == 'attackpath' and s.get('minimalRiskLevel')
                   for c in contacts for s in p(c, 'notificationsSources') or []):
            yield Finding('/subscriptions/%s/providers/Microsoft.Security/securityContacts/default' % sub,
                          "Subscription %s: nobody is notified about attack paths" % inv.sub_name(sub))


VM_VA = 'ffff0522-1e88-47fc-8382-2a80ba848f5d'              # Machines should have a vulnerability assessment solution
RUNNING_IMAGES = 'c609cf0f-71ab-41e9-a3c6-9a1f7fe1b8d5'     # Running container images should have vulnerabilities resolved
REGISTRY_IMAGES = 'c0b7cfc6-3172-465a-b378-53c7ff2cc0d5'    # Registry container images should have vulnerabilities resolved


def _unhealthy(inv, *assessments):
    """[(resource id, assessment id)] that Defender for Cloud reports as unhealthy."""
    rows = inv.query("securityresources | where type =~ 'microsoft.security/assessments' | where name in~ (%s) "
                     "| project id, name, type, subscriptionId, properties" % ', '.join("'%s'" % a for a in assessments))
    out = []
    for r in rows:
        if low(r.get('name')) in assessments and low(p(r, 'status.code')) == 'unhealthy':
            rid = p(r, 'resourceDetails.Id') or r['id']
            out.append((rid[:low(rid).rfind('/providers/microsoft.security/assessments/')] if '/microsoft.security/assessments/' in low(rid) else rid,
                        low(r['name'])))
    return out


@check(id='azure-cspm-defender-020', service='Defender for Cloud', rating=4,
       title='Container images have known vulnerabilities',
       description='Defender for Cloud found unresolved vulnerabilities in container images that are running in the cluster or stored in the registry. Needs Microsoft Defender for Containers or Defender CSPM.',
       rationale='Attackers use published vulnerabilities in images to get into a cluster. Images that are already running are exposed right now.',
       remediation='Open the recommendation in Defender for Cloud to see the images, rebuild them on an updated base image, redeploy, and delete old images from the registry.',
       references=['https://learn.microsoft.com/azure/defender-for-cloud/view-and-remediate-vulnerabilities-containers'],
       mcsb=['PV-5', 'PV-6'])
def image_vulnerabilities(inv):
    for rid, assessment in _unhealthy(inv, RUNNING_IMAGES, REGISTRY_IMAGES):
        yield Finding(rid, "%s: %s container images with unresolved vulnerabilities"
                      % (name_of(rid), 'running' if assessment == RUNNING_IMAGES else 'stored'))


@check(id='azure-cspm-compute-011', service='Compute', rating=2,
       title='VM is not scanned for vulnerabilities',
       description='Defender for Cloud reports that the machine has no vulnerability assessment solution. Needs Microsoft Defender for Servers.',
       rationale='Without scans, vulnerable software on the machine stays unknown until it is exploited.',
       remediation='Turn on "Vulnerability assessment for machines" or agentless scanning in the Defender for Servers plan settings.',
       references=['https://learn.microsoft.com/azure/defender-for-cloud/deploy-vulnerability-assessment-defender-vulnerability-management'],
       mcsb=['PV-5'])
def vm_vulnerability_scan(inv):
    for rid, _ in _unhealthy(inv, VM_VA):
        yield Finding(rid, "%s has no vulnerability assessment solution" % name_of(rid))
