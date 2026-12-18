"""Automation, Container Apps, App Configuration, SignalR / Web PubSub, Batch, IoT Hub and Service Fabric checks."""
from ..core import check, Finding, p, g, low, is_true, label

AUTOMATION = 'microsoft.automation/automationaccounts'
APPS = 'microsoft.app/containerapps'
APP_ENVS = 'microsoft.app/managedenvironments'
APPCONFIG = 'microsoft.appconfiguration/configurationstores'
SIGNALR = ('microsoft.signalrservice/signalr', 'microsoft.signalrservice/webpubsub')
BATCH = 'microsoft.batch/batchaccounts'
IOT = 'microsoft.devices/iothubs'
SF = 'microsoft.servicefabric/clusters'
SF_MANAGED = 'microsoft.servicefabric/managedclusters'
VARIABLES = '/variables?api-version=2023-11-01'


def _public(r):
    """publicNetworkAccess defaults to Enabled; Disabled and SecuredByPerimeter are both closed."""
    return low(p(r, 'publicNetworkAccess') or 'Enabled') == 'enabled'


# --------------------------------------------------------------------------
# Automation
# --------------------------------------------------------------------------
@check(id='azure-cspm-automation-001', service='Automation', rating=3,
       title='Automation account has unencrypted variables',
       description='One or more variables of the Automation account are stored without encryption, so anyone who can read the account can read their values.',
       rationale='Runbook variables often hold connection strings, keys or passwords. Unencrypted values are visible in the portal and API to every user with read access.',
       remediation='Recreate the variable as encrypted (an existing variable cannot be changed), or keep the value in Key Vault. Rotate any secret that was stored unencrypted.',
       references=['https://learn.microsoft.com/azure/automation/shared-resources/variables'],
       mcsb=['DP-4', 'IM-8'])
def automation_variables(inv):
    for acc, items in inv.child_lists(inv.resources(AUTOMATION), VARIABLES):
        names = sorted(v.get('name') or '?' for v in items if not is_true(p(v, 'isEncrypted')))
        if names:
            more = ' and %d more' % (len(names) - 20) if len(names) > 20 else ''
            yield Finding(acc['id'], "Automation account %s: unencrypted variable(s) %s%s" % (label(acc), ', '.join(names[:20]), more))


@check(id='azure-cspm-automation-002', service='Automation', rating=2,
       title='Automation account is reachable from all networks',
       description='Public network access is enabled on the Automation account.',
       rationale='Webhooks, runbook workers and the configuration endpoint can be reached from the Internet, so a leaked key or webhook URL can be used from anywhere.',
       remediation='Use private endpoints for the account and set public network access to Disabled.',
       references=['https://learn.microsoft.com/azure/automation/how-to/private-link-security'],
       mcsb=['NS-2'])
def automation_public(inv):
    for acc in inv.resources(AUTOMATION):
        # the API omits the property on accounts where it was never set; older versions report a boolean
        v = low(p(acc, 'publicNetworkAccess', True))
        if v in ('true', 'enabled'):
            yield Finding(acc['id'], "Automation account %s allows public network access" % label(acc))


@check(id='azure-cspm-automation-003', service='Automation', rating=2,
       title='Automation account allows access key authentication',
       description='Local authentication is enabled, so hybrid workers and DSC nodes can register with the account access keys.',
       rationale='The access keys are shared secrets with no identity behind them. Anyone holding one can register a machine and receive jobs, including any credentials they use.',
       remediation='Move to extension-based hybrid workers with Microsoft Entra authentication, then set disableLocalAuth to true.',
       references=['https://learn.microsoft.com/azure/automation/disable-local-authentication'],
       mcsb=['IM-1'])
def automation_local_auth(inv):
    for acc in inv.resources(AUTOMATION):
        if not is_true(p(acc, 'disableLocalAuth')):
            yield Finding(acc['id'], "Automation account %s allows access key authentication" % label(acc))


# --------------------------------------------------------------------------
# Container Apps
# --------------------------------------------------------------------------
@check(id='azure-cspm-containerapps-001', service='Container Apps', rating=2,
       title='Container app is reachable from the Internet without IP restrictions',
       description='The container app has external ingress in a public environment, and no IP allow rule limits who can connect.',
       rationale='Every app exposed to the Internet can be probed and attacked. Internal services are often exposed by accident because external ingress is a single setting.',
       remediation='Set ingress to internal if only other apps need it. Otherwise add IP restrictions, or put a gateway with a web application firewall in front. Accept the finding for apps meant to be public.',
       references=['https://learn.microsoft.com/azure/container-apps/ingress-overview', 'https://learn.microsoft.com/azure/container-apps/ip-restrictions'],
       mcsb=['NS-2'])
def containerapp_public(inv):
    apps = [a for a in inv.resources(APPS) if is_true(p(a, 'configuration.ingress.external'))]
    envs = dict((low(e['id']), e) for e in inv.resources(APP_ENVS)) if apps else {}
    for a in apps:
        if any(low(r.get('action')) == 'allow' for r in p(a, 'configuration.ingress.ipSecurityRestrictions') or []):
            continue
        env = envs.get(low(p(a, 'environmentId') or p(a, 'managedEnvironmentId')))
        if env is None:
            inv.skip("container app %s: its environment is not visible" % label(a))
            continue
        if is_true(p(env, 'vnetConfiguration.internal')) or not _public(env):
            continue
        yield Finding(a['id'], "Container app %s is public at %s" % (label(a), p(a, 'configuration.ingress.fqdn') or 'its ingress address'))


@check(id='azure-cspm-containerapps-002', service='Container Apps', rating=3,
       title='Container app accepts plain HTTP',
       description='Insecure connections are allowed on the container app ingress, so HTTP requests are not redirected to HTTPS.',
       rationale='Credentials, tokens and data sent over HTTP can be read or changed on the network path.',
       remediation='az containerapp ingress update -n <app> -g <rg> --allow-insecure false',
       references=['https://learn.microsoft.com/azure/container-apps/ingress-overview'],
       mcsb=['DP-3'])
def containerapp_http(inv):
    for a in inv.resources(APPS):
        if is_true(p(a, 'configuration.ingress.allowInsecure')):
            yield Finding(a['id'], "Container app %s allows insecure (HTTP) connections" % label(a))


@check(id='azure-cspm-containerapps-003', service='Container Apps', rating=1,
       title='Container app has no managed identity',
       description='Neither a system-assigned nor a user-assigned managed identity is enabled on the container app.',
       rationale='Without a managed identity, the app needs stored secrets to reach registries, databases and other Azure services.',
       remediation='Assign a managed identity and use it for registry pulls and access to Azure services.',
       references=['https://learn.microsoft.com/azure/container-apps/managed-identity'],
       mcsb=['IM-3'])
def containerapp_identity(inv):
    for a in inv.resources(APPS):
        if low(g(a, 'identity.type') or 'None') == 'none':
            yield Finding(a['id'], "Container app %s has no managed identity" % label(a))


# --------------------------------------------------------------------------
# App Configuration
# --------------------------------------------------------------------------
@check(id='azure-cspm-appconfig-001', service='App Configuration', rating=2,
       title='App Configuration store allows access key authentication',
       description='Local (access key) authentication is enabled on the App Configuration store.',
       rationale='Access keys are shared secrets that give access to all settings in the store and are not tied to an identity.',
       remediation='Move clients to Microsoft Entra ID, then: az appconfig update -n <store> -g <rg> --disable-local-auth true',
       references=['https://learn.microsoft.com/azure/azure-app-configuration/howto-disable-access-key-authentication'],
       mcsb=['IM-1'])
def appconfig_local_auth(inv):
    for s in inv.resources(APPCONFIG):
        if not is_true(p(s, 'disableLocalAuth')):
            yield Finding(s['id'], "App Configuration store %s allows access key authentication" % label(s))


@check(id='azure-cspm-appconfig-002', service='App Configuration', rating=2,
       title='App Configuration store is reachable from all networks',
       description='Public network access is enabled on the App Configuration store, or left on automatic with no private endpoint, which has the same effect.',
       rationale='Application settings reveal how systems are built and connected, and a leaked key can be used from anywhere.',
       remediation='Create a private endpoint and disable public network access: az appconfig update -n <store> -g <rg> --enable-public-network false',
       references=['https://learn.microsoft.com/azure/azure-app-configuration/howto-disable-public-access'],
       mcsb=['NS-2'])
def appconfig_public(inv):
    for s in inv.resources(APPCONFIG):
        if p(s, 'publicNetworkAccess') is None and p(s, 'privateEndpointConnections'):
            continue   # automatic: closed as soon as a private endpoint exists
        if _public(s):
            yield Finding(s['id'], "App Configuration store %s allows public network access" % label(s))


# --------------------------------------------------------------------------
# SignalR and Web PubSub
# --------------------------------------------------------------------------
def _signalr_label(r):
    return "%s %s" % ('Web PubSub' if low(r.get('type')).endswith('webpubsub') else 'SignalR', label(r))


@check(id='azure-cspm-signalr-001', service='SignalR and Web PubSub', rating=2,
       title='SignalR or Web PubSub allows access key authentication',
       description='Local (access key) authentication is enabled on the SignalR or Web PubSub service.',
       rationale='Anyone with the access key can send messages to every connected client or issue client tokens.',
       remediation='Move application servers to Microsoft Entra ID, then set disableLocalAuth to true.',
       references=['https://learn.microsoft.com/azure/azure-signalr/howto-disable-local-auth', 'https://learn.microsoft.com/azure/azure-web-pubsub/howto-disable-local-auth'],
       mcsb=['IM-1'])
def signalr_local_auth(inv):
    for r in inv.resources(*SIGNALR):
        if not is_true(p(r, 'disableLocalAuth')):
            yield Finding(r['id'], "%s allows access key authentication" % _signalr_label(r))


@check(id='azure-cspm-signalr-002', service='SignalR and Web PubSub', rating=2,
       title='SignalR or Web PubSub server and management endpoints are public',
       description='Server connections or the REST API are accepted from the public network. Client connections, which are normally public, are not reported.',
       rationale='Only your application servers need these endpoints. Leaving them public lets a leaked key be used from anywhere to push messages to all clients.',
       remediation='In Networking > Access control, allow only client connections from the public network and use private endpoints for server connections and the REST API.',
       references=['https://learn.microsoft.com/azure/azure-signalr/howto-network-access-control'],
       mcsb=['NS-2'])
def signalr_public(inv):
    for r in inv.resources(*SIGNALR):
        if not _public(r):
            continue
        acls = p(r, 'networkACLs')
        allow = [low(x) for x in g(acls or {}, 'publicNetwork.allow') or []]
        deny = [low(x) for x in g(acls or {}, 'publicNetwork.deny') or []]
        default_allow = not acls or low(acls.get('defaultAction')) == 'allow'
        opened = [x for x in ('ServerConnection', 'RESTAPI') if low(x) in allow or (default_allow and low(x) not in deny)]
        if opened:
            yield Finding(r['id'], "%s accepts %s from the public network" % (_signalr_label(r), ' and '.join(opened)))


# --------------------------------------------------------------------------
# Batch
# --------------------------------------------------------------------------
@check(id='azure-cspm-batch-001', service='Batch', rating=2,
       title='Batch account allows shared key authentication',
       description='Shared key is one of the allowed authentication modes of the Batch account (all modes are allowed if none is set).',
       rationale='Whoever holds an account key can create pools and run code with the pool identities, at your cost and without being identified.',
       remediation='Move clients to Microsoft Entra ID, then remove SharedKey from the allowed authentication modes.',
       references=['https://learn.microsoft.com/azure/batch/security-best-practices'],
       mcsb=['IM-1'])
def batch_shared_key(inv):
    for r in inv.resources(BATCH):
        modes = [low(m) for m in p(r, 'allowedAuthenticationModes') or []]
        if not modes or 'sharedkey' in modes:
            yield Finding(r['id'], "Batch account %s allows shared key authentication" % label(r))


@check(id='azure-cspm-batch-002', service='Batch', rating=2,
       title='Batch account is reachable from all networks',
       description='Public network access to the Batch account endpoint is enabled without a default Deny rule.',
       rationale='A leaked key or token can be used from anywhere to start compute and run code.',
       remediation='Set the account access default action to Deny and allow only known addresses, or disable public network access and use private endpoints.',
       references=['https://learn.microsoft.com/azure/batch/public-network-access'],
       mcsb=['NS-2'])
def batch_public(inv):
    for r in inv.resources(BATCH):
        if _public(r) and low(p(r, 'networkProfile.accountAccess.defaultAction') or 'Allow') == 'allow':
            yield Finding(r['id'], "Batch account %s accepts connections from all networks" % label(r))


# --------------------------------------------------------------------------
# IoT Hub
# --------------------------------------------------------------------------
@check(id='azure-cspm-iot-001', service='IoT Hub', rating=2,
       title='IoT hub service APIs allow shared access keys',
       description='Local authentication is enabled for the service APIs of the IoT hub, so shared access policies can be used to manage it.',
       rationale='The default iothubowner policy gives full control of the hub and every device through one shared key.',
       remediation='Move back-end services to Microsoft Entra ID, then set disableLocalAuth to true. Device authentication is a separate setting.',
       references=['https://learn.microsoft.com/azure/iot-hub/authenticate-authorize-azure-ad'],
       mcsb=['IM-1'])
def iot_local_auth(inv):
    for r in inv.resources(IOT):
        if not is_true(p(r, 'disableLocalAuth')):
            yield Finding(r['id'], "IoT hub %s allows shared access keys for its service APIs" % label(r))


@check(id='azure-cspm-iot-002', service='IoT Hub', rating=1,
       title='IoT hub is reachable from all networks',
       description='Public network access is enabled on the IoT hub and no IP filter limits who can connect.',
       rationale='Stolen device or service credentials can be used from anywhere. Hubs whose devices connect over the open Internet may need this.',
       remediation='Add IP filter rules with default action Deny, or use private endpoints and disable public network access. Accept the finding if devices connect from changing addresses.',
       references=['https://learn.microsoft.com/azure/iot-hub/iot-hub-ip-filtering', 'https://learn.microsoft.com/azure/iot-hub/iot-hub-public-network-access'],
       mcsb=['NS-2'])
def iot_public(inv):
    for r in inv.resources(IOT):
        if _public(r) and not p(r, 'ipFilterRules') and low(p(r, 'networkRuleSets.defaultAction') or 'Allow') == 'allow':
            yield Finding(r['id'], "IoT hub %s accepts connections from all networks" % label(r))


# --------------------------------------------------------------------------
# Service Fabric
# --------------------------------------------------------------------------
def protection_level(cluster):
    for section in p(cluster, 'fabricSettings') or []:
        if low(section.get('name')) == 'security':
            for param in section.get('parameters') or []:
                if low(param.get('name')) == 'clusterprotectionlevel':
                    return param.get('value')
    return None


@check(id='azure-cspm-servicefabric-001', service='Service Fabric', rating=3,
       title='Service Fabric node traffic is not encrypted and signed',
       description='ClusterProtectionLevel is not set to EncryptAndSign, so messages between cluster nodes are not both encrypted and signed.',
       rationale='Someone with access to the cluster network could read or change traffic between nodes.',
       remediation='Add ClusterProtectionLevel = EncryptAndSign to the Security section of the cluster fabric settings.',
       references=['https://learn.microsoft.com/azure/service-fabric/service-fabric-cluster-fabric-settings'],
       mcsb=['DP-3'])
def sf_protection(inv):
    for r in inv.resources(SF):
        level = protection_level(r)
        if low(level) != 'encryptandsign':
            yield Finding(r['id'], "Service Fabric cluster %s has ClusterProtectionLevel=%s" % (label(r), level or 'not set'))


@check(id='azure-cspm-servicefabric-002', service='Service Fabric', rating=2,
       title='Service Fabric cluster does not use Microsoft Entra ID for clients',
       description='No Microsoft Entra ID configuration is present on the cluster, so administrators sign in with client certificates only.',
       rationale='Client certificates are shared between people, are hard to revoke and cannot require multifactor authentication.',
       remediation='Configure Microsoft Entra ID for client access to the cluster and reserve certificates for automation.',
       references=['https://learn.microsoft.com/azure/service-fabric/service-fabric-cluster-creation-setup-aad'],
       mcsb=['IM-1'])
def sf_entra(inv):
    for r in inv.resources(SF, SF_MANAGED):
        if not p(r, 'azureActiveDirectory.tenantId'):
            yield Finding(r['id'], "Service Fabric cluster %s has no Microsoft Entra ID client authentication" % label(r))
