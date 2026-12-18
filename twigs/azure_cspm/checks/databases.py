"""Database checks: Azure SQL, PostgreSQL / MySQL flexible servers, Cosmos DB, Azure Cache for Redis."""
from ..core import check, Finding, p, low, is_true, label, version_tuple

SQL = 'microsoft.sql/servers'
SQLMI = 'microsoft.sql/managedinstances'
PG = 'microsoft.dbforpostgresql/flexibleservers'
MYSQL = 'microsoft.dbformysql/flexibleservers'
COSMOS = 'microsoft.documentdb/databaseaccounts'
REDIS = 'microsoft.cache/redis'
SQL_BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/azure-sql-security-baseline'
SQL_FW = '/firewallRules?api-version=2021-11-01'
SQL_AUDIT = '/auditingSettings/default?api-version=2021-11-01'
SQL_TDE = '/transparentDataEncryption/current?api-version=2021-11-01'
FLEX_API = {PG: '2022-12-01', MYSQL: '2021-05-01'}


def _fw_rules(body):
    return [(r.get('name'), p(r, 'startIpAddress'), p(r, 'endIpAddress')) for r in (body or {}).get('value') or []]


def _is_all(rule):
    start, end = rule[1], rule[2]
    return start == '0.0.0.0' and end == '255.255.255.255'


def _is_azure(rule):
    return rule[1] == '0.0.0.0' and rule[2] == '0.0.0.0'


# --------------------------------------------------------------------------
# Azure SQL
# --------------------------------------------------------------------------
@check(id='azure-cspm-sql-001', service='Azure SQL', rating=3,
       title='Azure SQL server has no Microsoft Entra administrator',
       description='The logical SQL server has no Microsoft Entra ID administrator configured, so only SQL authentication is possible.',
       rationale='SQL logins are passwords managed outside the identity platform, without MFA, Conditional Access or central de-provisioning.',
       remediation='Set a Microsoft Entra group as administrator: az sql server ad-admin create ...',
       references=['https://learn.microsoft.com/azure/azure-sql/database/authentication-aad-configure', SQL_BASELINE],
       mcsb=['IM-1'])
def sql_entra_admin(inv):
    for s in inv.resources(SQL):
        if not p(s, 'administrators.login') and not p(s, 'administrators.sid'):
            yield Finding(s['id'], "%s has no Microsoft Entra administrator" % label(s))


@check(id='azure-cspm-sql-002', service='Azure SQL', rating=2,
       title='Azure SQL server allows SQL authentication',
       description='Microsoft Entra-only authentication is not enabled on the SQL server or managed instance.',
       rationale='With SQL authentication enabled, password-based logins (including the server admin login) bypass MFA and Conditional Access.',
       remediation='Enable Microsoft Entra-only authentication: az sql server ad-only-auth enable -n <server> -g <rg>',
       references=['https://learn.microsoft.com/azure/azure-sql/database/authentication-azure-ad-only-authentication', SQL_BASELINE],
       mcsb=['IM-1'])
def sql_entra_only(inv):
    for s in inv.resources(SQL, SQLMI):
        if p(s, 'administrators.login') and not is_true(p(s, 'administrators.azureADOnlyAuthentication')):
            yield Finding(s['id'], "%s allows SQL authentication" % label(s))


@check(id='azure-cspm-sql-003', service='Azure SQL', rating=5,
       title='Azure SQL firewall allows the entire Internet',
       description='A server-level firewall rule allows 0.0.0.0 - 255.255.255.255.',
       rationale='Every address on the Internet can attempt to log in to the server; only credentials stand between attackers and the data.',
       remediation='Delete the rule and allow only specific client ranges, or disable public network access and use private endpoints.',
       references=['https://learn.microsoft.com/azure/azure-sql/database/firewall-configure', SQL_BASELINE],
       mcsb=['NS-2'])
def sql_fw_all(inv):
    servers = [s for s in inv.resources(SQL) if low(p(s, 'publicNetworkAccess')) != 'disabled']
    for s, body in inv.children(servers, SQL_FW):
        bad = [r[0] for r in _fw_rules(body) if _is_all(r)]
        if bad:
            yield Finding(s['id'], "%s firewall rule(s) open to the Internet: %s" % (label(s), ', '.join(bad)))


@check(id='azure-cspm-sql-004', service='Azure SQL', rating=2,
       title='Azure SQL firewall allows all Azure services',
       description='The "Allow Azure services and resources to access this server" rule (0.0.0.0 - 0.0.0.0) is enabled.',
       rationale='The rule admits connections from any Azure customer\'s resources, not just your own.',
       remediation='Turn off "Allow Azure services" and use virtual network rules or private endpoints for your own Azure resources.',
       references=['https://learn.microsoft.com/azure/azure-sql/database/firewall-configure', SQL_BASELINE],
       mcsb=['NS-2'])
def sql_fw_azure(inv):
    servers = [s for s in inv.resources(SQL) if low(p(s, 'publicNetworkAccess')) != 'disabled']
    for s, body in inv.children(servers, SQL_FW):
        if any(_is_azure(r) for r in _fw_rules(body)):
            yield Finding(s['id'], "%s allows access from all Azure services" % label(s))


@check(id='azure-cspm-sql-005', service='Azure SQL', rating=2,
       title='Azure SQL server public network access is enabled',
       description='The SQL server accepts connections over its public endpoint.',
       rationale='Private endpoints keep database traffic on private networks and remove the public attack surface.',
       remediation='Create private endpoints for clients and set public network access to Disabled.',
       references=['https://learn.microsoft.com/azure/azure-sql/database/connectivity-settings', SQL_BASELINE],
       mcsb=['NS-2'])
def sql_public(inv):
    for s in inv.resources(SQL):
        if low(p(s, 'publicNetworkAccess') or 'Enabled') != 'disabled':
            yield Finding(s['id'], "%s has publicNetworkAccess=%s" % (label(s), p(s, 'publicNetworkAccess') or 'Enabled'))


@check(id='azure-cspm-sql-006', service='Azure SQL', rating=3,
       title='Azure SQL allows TLS versions older than 1.2',
       description='The minimal TLS version of the SQL server or managed instance is lower than 1.2 or not set.',
       rationale='TLS 1.0 and 1.1 are deprecated and vulnerable.',
       remediation='az sql server update -n <server> -g <rg> --minimal-tls-version 1.2',
       references=['https://learn.microsoft.com/azure/azure-sql/database/connectivity-settings', SQL_BASELINE],
       mcsb=['DP-3'])
def sql_tls(inv):
    for s in inv.resources(SQL, SQLMI):
        tls = p(s, 'minimalTlsVersion')
        if not tls or low(tls) == 'none' or version_tuple(tls) < (1, 2):
            yield Finding(s['id'], "%s has minimalTlsVersion=%s" % (label(s), tls or 'not set'))


@check(id='azure-cspm-sql-007', service='Azure SQL', rating=3,
       title='Azure SQL server auditing is disabled',
       description='Server-level auditing is not enabled on the SQL server.',
       rationale='Audit logs record logins, queries and permission changes needed to detect and investigate database attacks.',
       remediation='Enable server auditing to a Log Analytics workspace or storage account: az sql server audit-policy update -n <server> -g <rg> --state Enabled ...',
       references=['https://learn.microsoft.com/azure/azure-sql/database/auditing-overview', SQL_BASELINE],
       mcsb=['LT-3'])
def sql_auditing(inv):
    for s, body in inv.children(inv.resources(SQL), SQL_AUDIT):
        if low(p(body or {}, 'state')) != 'enabled':
            yield Finding(s['id'], "%s auditing state is %s" % (label(s), p(body or {}, 'state') or 'not set'))


@check(id='azure-cspm-sql-008', service='Azure SQL', rating=3,
       title='Azure SQL database transparent data encryption is disabled',
       description='Transparent data encryption (TDE) is turned off on the database.',
       rationale='TDE encrypts database files, backups and logs at rest.',
       remediation='az sql db tde set --database <db> --server <server> -g <rg> --status Enabled',
       references=['https://learn.microsoft.com/azure/azure-sql/database/transparent-data-encryption-tde-overview', SQL_BASELINE],
       mcsb=['DP-4'])
def sql_tde(inv):
    dbs = [d for d in inv.resources('microsoft.sql/servers/databases') if low(d.get('name')) != 'master']
    for d, body in inv.children(dbs, SQL_TDE):
        if low(p(body or {}, 'state')) == 'disabled':
            yield Finding(d['id'], "Database %s has TDE disabled" % label(d))


@check(id='azure-cspm-sql-009', service='Azure SQL', rating=3,
       title='SQL Managed Instance public data endpoint is enabled',
       description='The managed instance exposes a public data endpoint.',
       rationale='The public endpoint makes the instance reachable from the Internet on port 3342, relying on NSG rules and credentials alone.',
       remediation='Disable the public data endpoint unless strictly required, and restrict the NSG rule for port 3342 to known sources.',
       references=['https://learn.microsoft.com/azure/azure-sql/managed-instance/public-endpoint-overview', SQL_BASELINE],
       mcsb=['NS-2'])
def sqlmi_public(inv):
    for s in inv.resources(SQLMI):
        if is_true(p(s, 'publicDataEndpointEnabled')):
            yield Finding(s['id'], "%s has the public data endpoint enabled" % label(s))


# --------------------------------------------------------------------------
# PostgreSQL / MySQL flexible servers
# --------------------------------------------------------------------------
FLEX_BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/azure-database-for-postgresql-flexible-server-security-baseline'


def _flex(inv):
    return inv.resources(PG, MYSQL)


def _engine(s):
    return 'PostgreSQL' if low(s.get('type')) == PG else 'MySQL'


def _flex_public(s):
    return low(p(s, 'network.publicNetworkAccess') or 'Enabled') != 'disabled' and not p(s, 'network.delegatedSubnetResourceId')


def _flex_children(inv, servers, suffix):
    out = []
    for t in (PG, MYSQL):
        group = [s for s in servers if low(s.get('type')) == t]
        if group:
            out.extend(inv.children(group, suffix + '?api-version=' + FLEX_API[t]))
    return out


@check(id='azure-cspm-dbflex-001', service='Azure Database for PostgreSQL / MySQL', rating=2,
       title='Flexible server public network access is enabled',
       description='The PostgreSQL or MySQL flexible server is reachable on a public endpoint.',
       rationale='Private access (VNet integration) or private endpoints remove the database from the Internet.',
       remediation='Use private access or private endpoints and disable public network access.',
       references=['https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-networking', FLEX_BASELINE],
       mcsb=['NS-2'])
def flex_public(inv):
    for s in _flex(inv):
        if _flex_public(s):
            yield Finding(s['id'], "%s server %s has public network access enabled" % (_engine(s), label(s)))


@check(id='azure-cspm-dbflex-002', service='Azure Database for PostgreSQL / MySQL', rating=5,
       title='Flexible server firewall allows the entire Internet',
       description='A firewall rule on the PostgreSQL or MySQL flexible server allows 0.0.0.0 - 255.255.255.255.',
       rationale='Any address on the Internet can attempt to authenticate to the database.',
       remediation='Delete the rule and allow only the client ranges that need access.',
       references=['https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-firewall-rules', FLEX_BASELINE],
       mcsb=['NS-2'])
def flex_fw_all(inv):
    for s, body in _flex_children(inv, [x for x in _flex(inv) if _flex_public(x)], '/firewallRules'):
        bad = [r[0] for r in _fw_rules(body) if _is_all(r)]
        if bad:
            yield Finding(s['id'], "%s server %s firewall rule(s) open to the Internet: %s" % (_engine(s), label(s), ', '.join(bad)))


@check(id='azure-cspm-dbflex-003', service='Azure Database for PostgreSQL / MySQL', rating=2,
       title='Flexible server firewall allows all Azure services',
       description='The flexible server allows public access from any Azure service (0.0.0.0 rule).',
       rationale='The rule admits connections from any Azure customer\'s resources.',
       remediation='Remove the "Allow public access from any Azure service" rule and use private networking for Azure clients.',
       references=['https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-firewall-rules', FLEX_BASELINE],
       mcsb=['NS-2'])
def flex_fw_azure(inv):
    for s, body in _flex_children(inv, [x for x in _flex(inv) if _flex_public(x)], '/firewallRules'):
        if any(_is_azure(r) for r in _fw_rules(body)):
            yield Finding(s['id'], "%s server %s allows access from all Azure services" % (_engine(s), label(s)))


@check(id='azure-cspm-dbflex-004', service='Azure Database for PostgreSQL / MySQL', rating=4,
       title='Flexible server does not require encrypted connections',
       description='The require_secure_transport server parameter is off.',
       rationale='Clients can connect without TLS, exposing credentials and data on the network.',
       remediation='Set the server parameter require_secure_transport to ON.',
       references=['https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-networking-ssl-tls', FLEX_BASELINE],
       mcsb=['DP-3'])
def flex_secure_transport(inv):
    for s, body in _flex_children(inv, _flex(inv), '/configurations/require_secure_transport'):
        val = p(body or {}, 'value')
        if low(val) == 'off':
            yield Finding(s['id'], "%s server %s has require_secure_transport=%s" % (_engine(s), label(s), val))


@check(id='azure-cspm-dbflex-005', service='Azure Database for PostgreSQL / MySQL', rating=3,
       title='Flexible server allows TLS versions older than 1.2',
       description='The PostgreSQL ssl_min_protocol_version or MySQL tls_version parameter permits TLS 1.0 or 1.1.',
       rationale='TLS 1.0 and 1.1 are deprecated and vulnerable.',
       remediation='Set ssl_min_protocol_version to TLSv1.2 (PostgreSQL) or tls_version to TLSv1.2,TLSv1.3 (MySQL).',
       references=['https://learn.microsoft.com/azure/mysql/flexible-server/concepts-networking', FLEX_BASELINE],
       mcsb=['DP-3'])
def flex_tls(inv):
    servers = _flex(inv)
    for s, body in _flex_children(inv, [x for x in servers if low(x.get('type')) == PG], '/configurations/ssl_min_protocol_version'):
        val = p(body or {}, 'value')
        if val and low(val) in ('tlsv1', 'tlsv1.0', 'tlsv1.1'):
            yield Finding(s['id'], "PostgreSQL server %s has ssl_min_protocol_version=%s" % (label(s), val))
    for s, body in _flex_children(inv, [x for x in servers if low(x.get('type')) == MYSQL], '/configurations/tls_version'):
        vals = [v.strip() for v in low(p(body or {}, 'value')).split(',') if v.strip()]
        if any(v in ('tlsv1', 'tlsv1.0', 'tlsv1.1') for v in vals):
            yield Finding(s['id'], "MySQL server %s has tls_version=%s" % (label(s), p(body or {}, 'value')))


@check(id='azure-cspm-dbflex-006', service='Azure Database for PostgreSQL / MySQL', rating=1,
       title='Flexible server does not use Microsoft Entra authentication',
       description='Microsoft Entra authentication is not enabled; only database passwords can be used.',
       rationale='Entra authentication brings MFA, Conditional Access and central account lifecycle to database access.',
       remediation='Enable Microsoft Entra authentication and add an Entra administrator on the server.',
       references=['https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-azure-ad-authentication', FLEX_BASELINE],
       mcsb=['IM-1'])
def flex_entra(inv):
    for s in inv.resources(PG):
        if low(p(s, 'authConfig.activeDirectoryAuth')) != 'enabled':
            yield Finding(s['id'], "PostgreSQL server %s does not have Microsoft Entra authentication enabled" % label(s))


@check(id='azure-cspm-dbflex-007', service='Azure Database for PostgreSQL / MySQL', rating=1,
       title='Flexible server backups are not geo-redundant',
       description='Geo-redundant backup storage is disabled on the flexible server.',
       rationale='Without geo-redundant backups a regional outage or disaster can make the database unrecoverable.',
       remediation='Enable geo-redundant backup (set at server creation; re-create or restore to a new server with it enabled).',
       references=['https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-backup-restore', FLEX_BASELINE],
       mcsb=['BR-1'])
def flex_geo_backup(inv):
    for s in _flex(inv):
        if low(p(s, 'backup.geoRedundantBackup')) == 'disabled':
            yield Finding(s['id'], "%s server %s has geo-redundant backup disabled" % (_engine(s), label(s)))


# --------------------------------------------------------------------------
# Cosmos DB
# --------------------------------------------------------------------------
COSMOS_BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/azure-cosmos-db-security-baseline'


@check(id='azure-cspm-cosmos-001', service='Azure Cosmos DB', rating=2,
       title='Cosmos DB account allows key-based authentication',
       description='Local (primary/secondary key) authentication is enabled on the Cosmos DB account.',
       rationale='Account keys give full data access, are not tied to an identity and are easily leaked in code and configuration.',
       remediation='Move clients to Microsoft Entra ID (data plane RBAC), then set disableLocalAuth to true.',
       references=['https://learn.microsoft.com/azure/cosmos-db/how-to-setup-rbac', COSMOS_BASELINE],
       mcsb=['IM-1'])
def cosmos_local_auth(inv):
    for a in inv.resources(COSMOS):
        if not is_true(p(a, 'disableLocalAuth')):
            yield Finding(a['id'], "%s allows key-based authentication" % label(a))


@check(id='azure-cspm-cosmos-002', service='Azure Cosmos DB', rating=3,
       title='Cosmos DB account is reachable from all networks',
       description='Public network access is enabled with no IP firewall rules and no virtual network filter.',
       rationale='Anyone holding a key or token can reach the account from anywhere on the Internet.',
       remediation='Configure IP firewall rules or virtual network service endpoints, or disable public network access and use private endpoints.',
       references=['https://learn.microsoft.com/azure/cosmos-db/how-to-configure-firewall', COSMOS_BASELINE],
       mcsb=['NS-2'])
def cosmos_network(inv):
    for a in inv.resources(COSMOS):
        if low(p(a, 'publicNetworkAccess') or 'Enabled') == 'disabled':
            continue
        if not p(a, 'ipRules') and not is_true(p(a, 'isVirtualNetworkFilterEnabled')):
            yield Finding(a['id'], "%s accepts connections from all networks" % label(a))


@check(id='azure-cspm-cosmos-003', service='Azure Cosmos DB', rating=2,
       title='Cosmos DB firewall allows all Azure datacenters',
       description='The Cosmos DB IP firewall includes 0.0.0.0, which admits connections from any Azure datacenter.',
       rationale='Any Azure customer\'s resources can reach the account.',
       remediation='Remove the 0.0.0.0 entry ("Accept connections from within public Azure datacenters") and allow specific networks instead.',
       references=['https://learn.microsoft.com/azure/cosmos-db/how-to-configure-firewall', COSMOS_BASELINE],
       mcsb=['NS-2'])
def cosmos_azure_dc(inv):
    for a in inv.resources(COSMOS):
        ips = [r.get('ipAddressOrRange') for r in p(a, 'ipRules') or []]
        if '0.0.0.0' in ips:
            yield Finding(a['id'], "%s firewall accepts all Azure datacenters" % label(a))


@check(id='azure-cspm-cosmos-004', service='Azure Cosmos DB', rating=3,
       title='Cosmos DB allows TLS versions older than 1.2',
       description='The minimal TLS version of the Cosmos DB account is TLS 1.0 or 1.1.',
       rationale='TLS 1.0 and 1.1 are deprecated and vulnerable.',
       remediation='Set minimalTlsVersion to Tls12.',
       references=['https://learn.microsoft.com/azure/cosmos-db/self-serve-minimum-tls-enforcement', COSMOS_BASELINE],
       mcsb=['DP-3'])
def cosmos_tls(inv):
    for a in inv.resources(COSMOS):
        tls = p(a, 'minimalTlsVersion')
        if low(tls) in ('tls', 'tls11'):
            yield Finding(a['id'], "%s has minimalTlsVersion=%s" % (label(a), tls))


@check(id='azure-cspm-cosmos-005', service='Azure Cosmos DB', rating=1,
       title='Cosmos DB keys can change account metadata',
       description='Key-based metadata write access is not disabled, so account keys can create or delete databases and containers.',
       rationale='Restricting metadata changes to Azure RBAC prevents a leaked key from deleting entire databases.',
       remediation='Set disableKeyBasedMetadataWriteAccess to true and manage databases/containers through ARM.',
       references=['https://learn.microsoft.com/azure/cosmos-db/role-based-access-control', COSMOS_BASELINE],
       mcsb=['PA-7'])
def cosmos_metadata(inv):
    for a in inv.resources(COSMOS):
        if is_true(p(a, 'disableLocalAuth')):
            continue
        if not is_true(p(a, 'disableKeyBasedMetadataWriteAccess')):
            yield Finding(a['id'], "%s allows metadata changes with account keys" % label(a))


# --------------------------------------------------------------------------
# Azure Cache for Redis
# --------------------------------------------------------------------------
REDIS_BASELINE = 'https://learn.microsoft.com/security/benchmark/azure/baselines/azure-cache-for-redis-security-baseline'


@check(id='azure-cspm-redis-001', service='Azure Cache for Redis', rating=4,
       title='Redis cache non-TLS port is enabled',
       description='The unencrypted port 6379 is enabled on the cache.',
       rationale='Traffic and the access key are sent in clear text over the non-TLS port.',
       remediation='az redis update -n <cache> -g <rg> --set enableNonSslPort=false',
       references=['https://learn.microsoft.com/azure/azure-cache-for-redis/cache-configure', REDIS_BASELINE],
       mcsb=['DP-3'])
def redis_non_tls(inv):
    for r in inv.resources(REDIS):
        if is_true(p(r, 'enableNonSslPort')):
            yield Finding(r['id'], "%s has the non-TLS port enabled" % label(r))


@check(id='azure-cspm-redis-002', service='Azure Cache for Redis', rating=3,
       title='Redis cache allows TLS versions older than 1.2',
       description='The minimum TLS version of the cache is 1.0 or 1.1.',
       rationale='TLS 1.0 and 1.1 are deprecated and vulnerable.',
       remediation='az redis update -n <cache> -g <rg> --set minimumTlsVersion=1.2',
       references=['https://learn.microsoft.com/azure/azure-cache-for-redis/cache-remove-tls-10-11', REDIS_BASELINE],
       mcsb=['DP-3'])
def redis_tls(inv):
    for r in inv.resources(REDIS):
        tls = p(r, 'minimumTlsVersion')
        if tls in ('1.0', '1.1'):
            yield Finding(r['id'], "%s has minimumTlsVersion=%s" % (label(r), tls))


@check(id='azure-cspm-redis-003', service='Azure Cache for Redis', rating=2,
       title='Redis cache public network access is enabled',
       description='The cache is reachable on a public endpoint.',
       rationale='Private endpoints keep cache traffic on private networks and remove the Internet attack surface.',
       remediation='Create a private endpoint and set publicNetworkAccess to Disabled.',
       references=['https://learn.microsoft.com/azure/azure-cache-for-redis/cache-private-link', REDIS_BASELINE],
       mcsb=['NS-2'])
def redis_public(inv):
    for r in inv.resources(REDIS):
        if p(r, 'subnetId'):
            continue
        if low(p(r, 'publicNetworkAccess') or 'Enabled') != 'disabled':
            yield Finding(r['id'], "%s has public network access enabled" % label(r))


@check(id='azure-cspm-redis-004', service='Azure Cache for Redis', rating=1,
       title='Redis cache allows access key authentication',
       description='Access key authentication is enabled on the cache.',
       rationale='Access keys are shared secrets that grant full access; Microsoft Entra authentication ties access to identities.',
       remediation='Enable Microsoft Entra authentication for the cache, move clients to it, then disable access key authentication.',
       references=['https://learn.microsoft.com/azure/azure-cache-for-redis/cache-azure-active-directory-for-authentication', REDIS_BASELINE],
       mcsb=['IM-1'])
def redis_keys(inv):
    for r in inv.resources(REDIS):
        if not is_true(p(r, 'disableAccessKeyAuthentication')):
            yield Finding(r['id'], "%s allows access key authentication" % label(r))


# --------------------------------------------------------------------------
# Vulnerability assessment, audit retention and connection logs
# --------------------------------------------------------------------------
SQL_VA_EXPRESS = '/sqlVulnerabilityAssessments/default?api-version=2025-01-01'
SQL_VA_CLASSIC = '/vulnerabilityAssessments/default?api-version=2021-11-01'


@check(id='azure-cspm-sql-010', service='Azure SQL', rating=2,
       title='Azure SQL vulnerability assessment is not enabled',
       description='Neither the express nor the classic configuration of SQL vulnerability assessment with recurring scans is enabled on the SQL server.',
       rationale='The scans find risky permissions, exposed data and missing security settings inside the databases, which cannot be seen from outside.',
       remediation='Enable Microsoft Defender for Azure SQL Databases, then enable vulnerability assessment with the express configuration on the server.',
       references=['https://learn.microsoft.com/azure/defender-for-cloud/sql-azure-vulnerability-assessment-overview', SQL_BASELINE],
       mcsb=['PV-5'])
def sql_va(inv):
    servers = inv.resources(SQL)
    on = set(s['id'] for s, body in inv.children(servers, SQL_VA_EXPRESS) if low(p(body or {}, 'state')) == 'enabled')
    rest = [s for s in servers if s['id'] not in on]
    skipped = len(inv.skips)
    on.update(s['id'] for s, body in inv.children(rest, SQL_VA_CLASSIC) if is_true(p(body or {}, 'recurringScans.isEnabled')))
    unread = ' '.join(reason for _, reason in inv.skips[skipped:])
    for s in rest:
        if s['id'] not in on and s['name'] + ':' not in unread:
            yield Finding(s['id'], "%s has no vulnerability assessment with recurring scans" % label(s))


@check(id='azure-cspm-sql-011', service='Azure SQL', rating=2,
       title='Azure SQL audit logs are kept for less than 90 days',
       description='Server auditing writes to a storage account and deletes the logs after fewer than 90 days.',
       rationale='Intrusions are often discovered months later. Without older audit logs you cannot tell which data was accessed.',
       remediation='Set the retention to 90 days or more (0 keeps the logs without limit), or send the audit logs to a Log Analytics workspace: az sql server audit-policy update -n <server> -g <rg> --retention-days 90',
       references=['https://learn.microsoft.com/azure/azure-sql/database/auditing-overview', SQL_BASELINE],
       mcsb=['LT-6'])
def sql_audit_retention(inv):
    for s, body in inv.children(inv.resources(SQL), SQL_AUDIT):
        days = p(body or {}, 'retentionDays') or 0
        if low(p(body or {}, 'state')) == 'enabled' and p(body, 'storageEndpoint') and 0 < int(days) < 90:
            yield Finding(s['id'], "%s keeps audit logs for %s days" % (label(s), days))


@check(id='azure-cspm-dbflex-008', service='Azure Database for PostgreSQL / MySQL', rating=2,
       title='Flexible server does not log connections',
       description='PostgreSQL: log_connections or log_disconnections is off. MySQL: audit_log_enabled is off, or audit_log_events does not include CONNECTION.',
       rationale='Connection logs show who connected, from where and when. They are needed to detect password guessing and to investigate a breach.',
       remediation='PostgreSQL: set log_connections and log_disconnections to on. MySQL: set audit_log_enabled to ON and include CONNECTION in audit_log_events. Then export the server logs with a diagnostic setting.',
       references=['https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-logging',
                   'https://learn.microsoft.com/azure/mysql/flexible-server/concepts-audit-logs'],
       mcsb=['LT-3'])
def flex_connection_logs(inv):
    problems = {}
    for kind, names in ((PG, ('log_connections', 'log_disconnections')), (MYSQL, ('audit_log_enabled', 'audit_log_events'))):
        servers = [s for s in _flex(inv) if low(s.get('type')) == kind]
        for name in names:
            for s, body in _flex_children(inv, servers, '/configurations/' + name):
                value = low(p(body or {}, 'value'))
                ok = 'connection' in [v.strip() for v in value.split(',')] if name == 'audit_log_events' else value not in ('', 'off')
                if not ok:
                    problems.setdefault(s['id'], (s, []))[1].append('%s=%s' % (name, value or 'not set'))
    for s, bad in problems.values():
        yield Finding(s['id'], "%s server %s has %s" % (_engine(s), label(s), ', '.join(bad)))
