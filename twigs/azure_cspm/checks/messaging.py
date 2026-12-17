"""Event Hubs, Service Bus and Event Grid checks."""
from ..core import check, Finding, p, low, is_true, label

EH = 'microsoft.eventhub/namespaces'
SB = 'microsoft.servicebus/namespaces'
EG = ('microsoft.eventgrid/topics', 'microsoft.eventgrid/domains', 'microsoft.eventgrid/namespaces')
RULES_API = '2022-10-01-preview'
NAMES = {EH: 'Event Hubs namespace', SB: 'Service Bus namespace',
         'microsoft.eventgrid/topics': 'Event Grid topic', 'microsoft.eventgrid/domains': 'Event Grid domain',
         'microsoft.eventgrid/namespaces': 'Event Grid namespace'}


def _what(r):
    return "%s %s" % (NAMES.get(low(r.get('type')), r.get('type')), label(r))


@check(id='azure-cspm-messaging-001', service='Messaging', rating=2,
       title='Messaging service allows shared access key authentication',
       description='Local (SAS key) authentication is enabled on the Event Hubs / Service Bus namespace or Event Grid resource.',
       rationale='SAS keys are shared secrets that are easily leaked and not tied to an identity; Microsoft Entra ID provides per-identity access and auditing.',
       remediation='Move clients to Microsoft Entra ID, then set disableLocalAuth to true.',
       references=['https://learn.microsoft.com/azure/event-hubs/authorize-access-event-hubs', 'https://learn.microsoft.com/azure/service-bus-messaging/disable-local-authentication'],
       mcsb=['IM-1'])
def local_auth(inv):
    for r in inv.resources(EH, SB, *EG):
        if not is_true(p(r, 'disableLocalAuth')):
            yield Finding(r['id'], "%s allows SAS key authentication" % _what(r))


@check(id='azure-cspm-messaging-002', service='Messaging', rating=2,
       title='Messaging service is reachable from all networks',
       description='Public network access is enabled without IP or virtual network restrictions.',
       rationale='Leaked keys or tokens can be used from anywhere on the Internet to read or inject messages.',
       remediation='Configure IP firewall / virtual network rules (default action Deny) or private endpoints, and disable public network access where possible.',
       references=['https://learn.microsoft.com/azure/event-hubs/network-security', 'https://learn.microsoft.com/azure/service-bus-messaging/network-security'],
       mcsb=['NS-2'])
def network(inv):
    for t in (EH, SB):
        ns = [r for r in inv.resources(t) if low(p(r, 'publicNetworkAccess') or 'Enabled') != 'disabled']
        for r, body in inv.children(ns, '/networkRuleSets/default?api-version=' + RULES_API):
            rules = body or {}
            if low(p(rules, 'publicNetworkAccess') or 'Enabled') == 'disabled':
                continue
            if low(p(rules, 'defaultAction') or 'Allow') == 'allow' or not (p(rules, 'ipRules') or p(rules, 'virtualNetworkRules')):
                yield Finding(r['id'], "%s accepts connections from all networks" % _what(r))
    for r in inv.resources(*EG):
        if low(p(r, 'publicNetworkAccess') or 'Enabled') != 'disabled' and not p(r, 'inboundIpRules'):
            yield Finding(r['id'], "%s accepts connections from all networks" % _what(r))


@check(id='azure-cspm-messaging-003', service='Messaging', rating=3,
       title='Messaging service allows TLS versions older than 1.2',
       description='The minimum TLS version of the namespace or Event Grid resource is 1.0 or 1.1.',
       rationale='TLS 1.0 and 1.1 are deprecated and vulnerable.',
       remediation='Set the minimum TLS version to 1.2.',
       references=['https://learn.microsoft.com/azure/event-hubs/transport-layer-security-configure-minimum-version'],
       mcsb=['DP-3'])
def tls(inv):
    for r in inv.resources(EH, SB, *EG):
        v = p(r, 'minimumTlsVersion') or p(r, 'minimumTlsVersionAllowed')
        if v in ('1.0', '1.1'):
            yield Finding(r['id'], "%s has minimum TLS version %s" % (_what(r), v))
