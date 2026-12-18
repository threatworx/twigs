"""Data platform checks: Azure Databricks, Synapse Analytics, Data Factory, API Management."""
from ..core import check, Finding, p, low, is_true, label

DBX = 'microsoft.databricks/workspaces'
SYN = 'microsoft.synapse/workspaces'
ADF = 'microsoft.datafactory/factories'
APIM = 'microsoft.apimanagement/service'
SYN_FW = '/firewallRules?api-version=2021-06-01'


@check(id='azure-cspm-data-001', service='Data Platform', rating=2,
       title='Databricks workspace clusters use public IPs',
       description='Secure cluster connectivity (No Public IP) is not enabled on the Databricks workspace.',
       rationale='Cluster nodes get public IP addresses and open inbound ports, increasing exposure of the compute that processes your data.',
       remediation='Enable secure cluster connectivity (No Public IP) on the workspace (VNet injection may be required).',
       references=['https://learn.microsoft.com/azure/databricks/security/network/classic/secure-cluster-connectivity'],
       mcsb=['NS-2'])
def dbx_npip(inv):
    for w in inv.resources(DBX):
        if not is_true(p(w, 'parameters.enableNoPublicIp.value')):
            yield Finding(w['id'], "Databricks workspace %s does not use secure cluster connectivity" % label(w))


@check(id='azure-cspm-data-002', service='Data Platform', rating=1,
       title='Databricks workspace front end is publicly accessible',
       description='Public network access to the Databricks workspace web application and APIs is enabled.',
       rationale='Private Link for the workspace front end restricts user and API access to corporate networks.',
       remediation='Configure front-end Private Link and set public network access to Disabled, or use IP access lists.',
       references=['https://learn.microsoft.com/azure/databricks/security/network/front-end/'],
       mcsb=['NS-2'])
def dbx_public(inv):
    for w in inv.resources(DBX):
        if low(p(w, 'publicNetworkAccess') or 'Enabled') != 'disabled':
            yield Finding(w['id'], "Databricks workspace %s allows public network access" % label(w))


@check(id='azure-cspm-data-003', service='Data Platform', rating=4,
       title='Synapse workspace firewall allows the entire Internet',
       description='A Synapse workspace firewall rule allows 0.0.0.0 - 255.255.255.255.',
       rationale='SQL pools and workspace endpoints can be reached from any address on the Internet.',
       remediation='Delete the rule and allow only required client ranges, or disable public network access and use managed private endpoints.',
       references=['https://learn.microsoft.com/azure/synapse-analytics/security/synapse-workspace-ip-firewall'],
       mcsb=['NS-2'])
def synapse_fw(inv):
    ws = [w for w in inv.resources(SYN) if low(p(w, 'publicNetworkAccess') or 'Enabled') != 'disabled']
    for w, body in inv.children(ws, SYN_FW):
        bad = [r.get('name') for r in (body or {}).get('value') or []
               if p(r, 'startIpAddress') == '0.0.0.0' and p(r, 'endIpAddress') == '255.255.255.255']
        if bad:
            yield Finding(w['id'], "Synapse workspace %s firewall rule(s) open to the Internet: %s" % (label(w), ', '.join(bad)))


@check(id='azure-cspm-data-004', service='Data Platform', rating=1,
       title='Synapse workspace does not use a managed virtual network',
       description='The Synapse workspace was created without a managed virtual network.',
       rationale='A managed virtual network with data exfiltration protection restricts outbound connections to approved targets.',
       remediation='Create new workspaces with a managed virtual network and data exfiltration protection (cannot be changed after creation).',
       references=['https://learn.microsoft.com/azure/synapse-analytics/security/synapse-workspace-managed-vnet'],
       mcsb=['NS-1'])
def synapse_mvnet(inv):
    for w in inv.resources(SYN):
        if low(p(w, 'managedVirtualNetwork')) != 'default':
            yield Finding(w['id'], "Synapse workspace %s has no managed virtual network" % label(w))


@check(id='azure-cspm-data-005', service='Data Platform', rating=2,
       title='Synapse workspace allows SQL authentication',
       description='Microsoft Entra-only authentication is not enabled on the Synapse workspace.',
       rationale='SQL logins bypass MFA and Conditional Access.',
       remediation='Enable Microsoft Entra-only authentication on the workspace.',
       references=['https://learn.microsoft.com/azure/synapse-analytics/sql/active-directory-authentication'],
       mcsb=['IM-1'])
def synapse_entra_only(inv):
    for w in inv.resources(SYN):
        if not is_true(p(w, 'azureADOnlyAuthentication')):
            yield Finding(w['id'], "Synapse workspace %s allows SQL authentication" % label(w))


@check(id='azure-cspm-data-006', service='Data Platform', rating=1,
       title='Data Factory is publicly accessible',
       description='Public network access to the Data Factory is enabled.',
       rationale='Private endpoints keep authoring and integration runtime traffic on private networks.',
       remediation='Use private endpoints and set public network access to Disabled.',
       references=['https://learn.microsoft.com/azure/data-factory/data-factory-private-link'],
       mcsb=['NS-2'])
def adf_public(inv):
    for f in inv.resources(ADF):
        if low(p(f, 'publicNetworkAccess') or 'Enabled') != 'disabled':
            yield Finding(f['id'], "Data Factory %s allows public network access" % label(f))


INSECURE_APIM = (
    'microsoft.windowsazure.apimanagement.gateway.security.protocols.tls10',
    'microsoft.windowsazure.apimanagement.gateway.security.protocols.tls11',
    'microsoft.windowsazure.apimanagement.gateway.security.protocols.ssl30',
    'microsoft.windowsazure.apimanagement.gateway.security.backend.protocols.tls10',
    'microsoft.windowsazure.apimanagement.gateway.security.backend.protocols.tls11',
    'microsoft.windowsazure.apimanagement.gateway.security.backend.protocols.ssl30',
    'microsoft.windowsazure.apimanagement.gateway.security.ciphers.tripledes168',
)


@check(id='azure-cspm-apim-001', service='API Management', rating=3,
       title='API Management allows insecure protocols or ciphers',
       description='TLS 1.0/1.1, SSL 3.0 or 3DES is enabled for client or backend connections of the API Management service.',
       rationale='Old protocols and ciphers allow downgrade and decryption attacks against API traffic.',
       remediation='Disable the legacy protocols and ciphers in API Management > Protocols + ciphers.',
       references=['https://learn.microsoft.com/azure/api-management/api-management-howto-manage-protocols-ciphers'],
       mcsb=['DP-3'])
def apim_protocols(inv):
    for s in inv.resources(APIM):
        props = dict((low(k), v) for k, v in (p(s, 'customProperties') or {}).items())
        on = [k.split('.security.', 1)[1] for k in INSECURE_APIM if low(props.get(k)) == 'true']
        if on:
            yield Finding(s['id'], "API Management %s enables: %s" % (label(s), ', '.join(on)))


@check(id='azure-cspm-apim-002', service='API Management', rating=2,
       title='API Management does not block old control plane API versions',
       description='No minimum control plane API version is set, so management API versions older than 2019-12-01 can be used.',
       rationale='Older management API versions can return secrets (e.g. named values, subscription keys) to users with read-only access.',
       remediation='Set the minimum API version: az apim update -n <service> -g <rg> --set properties.apiVersionConstraint.minApiVersion=2021-08-01',
       references=['https://learn.microsoft.com/azure/api-management/breaking-changes/api-version-retirement-sep-2023'],
       mcsb=['PA-7'])
def apim_min_api(inv):
    for s in inv.resources(APIM):
        v = p(s, 'apiVersionConstraint.minApiVersion')
        if not v or v < '2019-12-01':
            yield Finding(s['id'], "API Management %s has minApiVersion=%s" % (label(s), v or 'not set'))


APIM_API = '?api-version=2022-08-01'


@check(id='azure-cspm-apim-003', service='API Management', rating=3,
       title='API Management does not validate backend certificates',
       description='A backend is configured to skip validation of the certificate chain or the certificate name.',
       rationale='Without validation, the gateway cannot tell the real backend from an attacker in between, who can then read and change API traffic and credentials.',
       remediation='Turn on "Validate certificate chain" and "Validate certificate name" for the backend. For private certificate authorities, upload the CA certificate to API Management.',
       references=['https://learn.microsoft.com/azure/api-management/backends'],
       mcsb=['DP-3', 'IM-4'])
def apim_backends(inv):
    for s, items in inv.child_lists(inv.resources(APIM), '/backends' + APIM_API):
        bad = [b.get('name') for b in items if p(b, 'tls.validateCertificateChain') is False or p(b, 'tls.validateCertificateName') is False]
        if bad:
            yield Finding(s['id'], "API Management %s skips certificate validation for backend(s): %s" % (label(s), ', '.join(sorted(map(str, bad)))))


@check(id='azure-cspm-apim-004', service='API Management', rating=2,
       title='API Management secrets are not stored in Key Vault',
       description='A secret named value is stored in API Management itself instead of being a reference to Key Vault.',
       rationale='Secrets kept in API Management are not rotated centrally, and reads of them are not audited the way Key Vault access is.',
       remediation='Store the secret in Key Vault and change the named value to a Key Vault reference that uses the managed identity of the service.',
       references=['https://learn.microsoft.com/azure/api-management/api-management-howto-properties'],
       mcsb=['IM-8'])
def apim_named_values(inv):
    for s, items in inv.child_lists(inv.resources(APIM), '/namedValues' + APIM_API):
        bad = [p(v, 'displayName') or v.get('name') for v in items if is_true(p(v, 'secret')) and not p(v, 'keyVault.secretIdentifier')]
        bad = [b for b in bad if not low(b).startswith('logger-credentials')]   # created by the platform for loggers
        if bad:
            yield Finding(s['id'], "API Management %s holds secret named value(s) outside Key Vault: %s" % (label(s), ', '.join(sorted(map(str, bad)))))


@check(id='azure-cspm-apim-005', service='API Management', rating=2,
       title='API Management subscription gives access to all APIs',
       description='An active API Management subscription is scoped to all APIs instead of one product or API. The built-in all-access subscription is not reported.',
       rationale='One leaked subscription key then opens every API, including those added later.',
       remediation='Replace it with subscriptions scoped to the product or API each client needs, then cancel the broad one.',
       references=['https://learn.microsoft.com/azure/api-management/api-management-subscriptions'],
       mcsb=['PA-7'])
def apim_subscriptions(inv):
    for s, items in inv.child_lists(inv.resources(APIM), '/subscriptions' + APIM_API):
        bad = [p(x, 'displayName') or x.get('name') for x in items
               if low(p(x, 'state')) == 'active' and low(p(x, 'scope')).rstrip('/').endswith('/apis')]
        if bad:
            yield Finding(s['id'], "API Management %s: subscription(s) for all APIs: %s" % (label(s), ', '.join(sorted(map(str, bad)))))
