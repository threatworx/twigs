"""Per-tenant data cache shared by all checks.

Resources come from Azure Resource Graph (one query per resource type, covering
every subscription of the tenant). Settings that Resource Graph does not return
are read with ARM REST (batched) or Microsoft Graph and cached here as well.
"""
import json
import logging

from .az import AzError
from .core import NotEvaluated, low

_PROJECT_FULL = "project id, name, type, location, subscriptionId, resourceGroup, kind, sku, tags, identity, properties, managedBy"
_PROJECT_MIN = "project id, name, type, subscriptionId, resourceGroup, properties"

# Resource types fetched together in a single Resource Graph query per tenant. Types not listed
# here still work; they are fetched with their own query.
PREFETCH_TYPES = (
    'microsoft.app/containerapps', 'microsoft.app/managedenvironments', 'microsoft.appconfiguration/configurationstores',
    'microsoft.automation/automationaccounts', 'microsoft.batch/batchaccounts', 'microsoft.devices/iothubs',
    'microsoft.logic/workflows', 'microsoft.network/virtualnetworkgateways', 'microsoft.network/vpnserverconfigurations',
    'microsoft.servicefabric/clusters', 'microsoft.servicefabric/managedclusters',
    'microsoft.signalrservice/signalr', 'microsoft.signalrservice/webpubsub',
    'microsoft.apimanagement/service', 'microsoft.cache/redis', 'microsoft.cdn/profiles',
    'microsoft.cognitiveservices/accounts', 'microsoft.compute/disks', 'microsoft.compute/virtualmachines',
    'microsoft.compute/virtualmachinescalesets', 'microsoft.containerregistry/registries',
    'microsoft.containerservice/managedclusters', 'microsoft.databricks/workspaces', 'microsoft.datafactory/factories',
    'microsoft.dataprotection/backupvaults', 'microsoft.dbformysql/flexibleservers',
    'microsoft.dbforpostgresql/flexibleservers', 'microsoft.documentdb/databaseaccounts', 'microsoft.eventgrid/domains',
    'microsoft.eventgrid/namespaces', 'microsoft.eventgrid/topics', 'microsoft.eventhub/namespaces',
    'microsoft.insights/activitylogalerts', 'microsoft.keyvault/vaults', 'microsoft.machinelearningservices/workspaces',
    'microsoft.network/applicationgateways', 'microsoft.network/applicationgatewaywebapplicationfirewallpolicies',
    'microsoft.network/azurefirewalls', 'microsoft.network/bastionhosts', 'microsoft.network/firewallpolicies',
    'microsoft.network/frontdoors', 'microsoft.network/frontdoorwebapplicationfirewallpolicies',
    'microsoft.network/networkinterfaces', 'microsoft.network/networksecuritygroups', 'microsoft.network/networkwatchers',
    'microsoft.network/networkwatchers/flowlogs', 'microsoft.network/publicipaddresses',
    'microsoft.network/virtualnetworks', 'microsoft.operationalinsights/workspaces', 'microsoft.recoveryservices/vaults',
    'microsoft.search/searchservices', 'microsoft.servicebus/namespaces', 'microsoft.sql/managedinstances',
    'microsoft.sql/servers', 'microsoft.sql/servers/databases', 'microsoft.storage/storageaccounts',
    'microsoft.synapse/workspaces', 'microsoft.web/sites',
)


class Inventory(object):
    def __init__(self, az, tenant_id, subscriptions):
        self.az = az
        self.tenant_id = tenant_id
        self.subscriptions = list(subscriptions)     # [{'id','name','tenantId'}], ids lowercase
        self.sub_ids = [s['id'] for s in self.subscriptions]
        self._names = dict((s['id'], s['name']) for s in self.subscriptions)
        self._cache = {}
        self.current_check = None
        self.skips = []                               # (check_id, reason)

    # ------------------------------------------------------------------
    def sub_name(self, sub_id):
        return self._names.get(low(sub_id), sub_id)

    def skip(self, reason):
        """Record that part of the current check could not be evaluated."""
        self.skips.append((self.current_check, reason))

    def _cached(self, key, fn):
        if key not in self._cache:
            try:
                self._cache[key] = (True, fn())
            except AzError as e:
                self._cache[key] = (False, e)
        ok, val = self._cache[key]
        if not ok:
            raise NotEvaluated(str(val))
        return val

    # ------------------------------------------------------------------
    # Resource Graph
    # ------------------------------------------------------------------
    def query(self, kql):
        return self._cached(('arg', kql), lambda: self.az.arg(kql, self.sub_ids))

    def _prefetch(self):
        """One paged Resource Graph query for all commonly checked types (instead of one query per type)."""
        def fetch():
            kql = "resources | where type in~ (%s) | %s" % (', '.join("'%s'" % t for t in PREFETCH_TYPES), _PROJECT_FULL)
            by_type = dict((t, []) for t in PREFETCH_TYPES)
            for row in self.az.arg(kql, self.sub_ids):
                by_type.setdefault(low(row.get('type')), []).append(row)
            return by_type
        return self._cached(('arg', 'prefetch'), fetch)

    def resources(self, *types, **kw):
        """All resources of the given types (lowercase ARM types)."""
        table = kw.get('table', 'resources')
        out = []
        for t in types:
            t = t.lower()
            if table == 'resources' and t in PREFETCH_TYPES:
                out.extend(self._prefetch()[t])
                continue
            proj = _PROJECT_FULL if table == 'resources' else _PROJECT_MIN
            out.extend(self.query("%s | where type =~ '%s' | %s" % (table, t, proj)))
        return out

    def type_counts(self):
        """{(subscription_id, type): count} for every resource type in the tenant."""
        def fetch():
            rows = self.az.arg("resources | summarize n=count() by subscriptionId, type", self.sub_ids)
            return dict(((low(r.get('subscriptionId')), low(r.get('type'))), r.get('n') or 0) for r in rows)
        return self._cached(('arg', 'type_counts'), fetch)

    def has_type(self, sub_id, *types):
        counts = self.type_counts()
        return any(counts.get((low(sub_id), t.lower()), 0) for t in types)

    def mg_ancestors(self, sub_id):
        """Management group names above a subscription (lowercase)."""
        def fetch():
            rows = self.az.arg("resourcecontainers | where type =~ 'microsoft.resources/subscriptions' "
                               "| project subscriptionId, properties", self.sub_ids)
            out = {}
            for r in rows:
                chain = ((r.get('properties') or {}).get('managementGroupAncestorsChain')) or []
                out[low(r.get('subscriptionId'))] = [low(m.get('name')) for m in chain]
            return out
        try:
            return self._cached(('arg', 'mg_chain'), fetch).get(low(sub_id), [])
        except NotEvaluated:
            return []

    # ------------------------------------------------------------------
    # ARM REST
    # ------------------------------------------------------------------
    def get(self, path):
        return self._cached(('rest', path), lambda: self.az.rest('get', path))

    def get_optional(self, path):
        """Like get(), but None if the object does not exist (404). Other failures raise NotEvaluated."""
        try:
            return self.get(path)
        except NotEvaluated:
            if getattr(self._cache[('rest', path)][1], 'kind', '') == 'notfound':
                return None
            raise

    def post(self, path, body):
        """Read-only POST, such as a Cost Management query."""
        return self._cached(('post', path, json.dumps(body, sort_keys=True)), lambda: self.az.rest('post', path, body))

    def get_list(self, path):
        return self._cached(('list', path), lambda: self.az.rest_list(path))

    def per_subscription(self, path_fmt, subs=None):
        """Yield (sub_id, value list) for '/subscriptions/{sub}/...' collections.
        Subscriptions that fail are recorded as not evaluated and skipped."""
        for sub in (subs if subs is not None else self.sub_ids):
            try:
                yield sub, self.get_list(path_fmt.format(sub=sub))
            except NotEvaluated as e:
                self.skip("subscription %s: %s" % (self.sub_name(sub), str(e)))

    def children(self, resources, suffix):
        """GET resource_id + suffix for every resource (batched).
        Returns [(resource, body)] for successful reads; failures are recorded."""
        paths = {}
        for r in resources:
            paths[r['id'] + suffix] = r
        todo = [x for x in paths if ('rest', x) not in self._cache]
        if todo:
            for path, (status, body) in self.az.batch_get(todo).items():
                if status == 'ok':
                    self._cache[('rest', path)] = (True, body)
                else:
                    self._cache[('rest', path)] = (False, AzError("%s: %s" % (status, path.split('?')[0]), status))
        out = []
        failures = []
        for path, r in paths.items():
            ok, val = self._cache[('rest', path)]
            if ok:
                out.append((r, val))
            elif getattr(val, 'kind', '') != 'notfound':
                failures.append((r, val))
        for r, err in failures[:20]:
            self.skip("%s: %s" % (r.get('name') or r.get('id'), str(err)))
        if len(failures) > 20:
            self.skip("... and %d more resources" % (len(failures) - 20))
        return out

    def child_lists(self, resources, suffix):
        """children() for collections: [(resource, all items)], following nextLink."""
        out = []
        for r, body in self.children(resources, suffix):
            items = list((body or {}).get('value') or [])
            link = (body or {}).get('nextLink')
            if link:
                try:
                    items += self.get_list(link)
                except NotEvaluated as e:
                    self.skip("%s: list is incomplete: %s" % (r.get('name') or r.get('id'), str(e)))
            out.append((r, items))
        return out

    # ------------------------------------------------------------------
    # Microsoft Graph (tenant of the current az login context)
    # ------------------------------------------------------------------
    def graph(self, path):
        url = self.az.graph + path
        return self._cached(('graph', path), lambda: self.az.rest('get', url))

    def graph_list(self, path):
        url = self.az.graph + path
        return self._cached(('graphlist', path), lambda: self.az.rest_list(url))

    def graph_objects(self, ids):
        """{id: directoryObject} for the ids that exist (directoryObjects/getByIds)."""
        ids = sorted(set(i for i in ids if i))
        def fetch():
            found = {}
            for i in range(0, len(ids), 1000):
                r = self.az.rest('post', self.az.graph + '/v1.0/directoryObjects/getByIds',
                                 {'ids': ids[i:i + 1000], 'types': ['user', 'group', 'servicePrincipal']}) or {}
                for o in r.get('value') or []:
                    found[low(o.get('id'))] = o
            return found
        return self._cached(('graph', 'getByIds', tuple(ids)), fetch)

    # ------------------------------------------------------------------
    # Key Vault data plane
    # ------------------------------------------------------------------
    def vault_list(self, vault_uri, collection):
        """List keys / secrets / certificates of a vault (data plane)."""
        base = vault_uri.rstrip('/')
        host = base.split('://', 1)[-1]
        resource = 'https://' + host.split('.', 1)[1] if '.' in host else None
        url = '%s/%s?api-version=7.4' % (base, collection)
        return self._cached(('kv', url), lambda: self.az.rest_list(url, resource=resource))


def log_skips(skips):
    for check_id, reason in skips:
        logging.debug("Not evaluated [%s]: %s", check_id, reason)
