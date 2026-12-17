"""Check registry, findings and small helpers shared by all Azure CSPM check packs."""
import datetime

CHECKS = []          # registered Check objects, in registration order
_IDS = set()

SEVERITY = {1: 'Info', 2: 'Low', 3: 'Medium', 4: 'High', 5: 'Critical'}


class NotEvaluated(Exception):
    """Raised by a check (or the inventory) when the check cannot be evaluated,
    e.g. missing permission, API not available, data plane unreachable."""


class Check(object):
    def __init__(self, fn, id, service, rating, title, description, rationale, remediation,
                 references=(), mcsb=(), scope='subscription', permissions='Reader'):
        if id in _IDS:
            raise ValueError("Duplicate Azure CSPM check id " + id)
        if scope not in ('subscription', 'tenant'):
            raise ValueError("Invalid scope for " + id)
        if int(rating) not in SEVERITY:
            raise ValueError("Invalid rating for " + id)
        _IDS.add(id)
        self.fn = fn
        self.id = id
        self.service = service
        self.rating = int(rating)
        self.title = title
        self.description = description
        self.rationale = rationale
        self.remediation = remediation
        self.references = list(references)
        self.mcsb = list(mcsb)
        self.scope = scope
        self.permissions = permissions

    def __repr__(self):
        return '<Check %s>' % self.id


def check(**meta):
    """Decorator registering a check function. The function receives the tenant
    Inventory and yields Finding objects."""
    def deco(fn):
        CHECKS.append(Check(fn, **meta))
        return fn
    return deco


class Finding(object):
    """A failed check for one resource.

    resource_id      ARM resource ID (or a synthetic ID for settings that are not resources)
    details          human readable evidence
    subscription_id  defaults to the subscription in resource_id
    tenant_id        for tenant scope (Entra ID) findings
    """
    def __init__(self, resource_id, details, subscription_id=None, tenant_id=None):
        self.resource_id = resource_id
        self.details = details
        self.subscription_id = (subscription_id or sub_of(resource_id) or '').lower() or None
        self.tenant_id = tenant_id

    def __repr__(self):
        return '<Finding %s %s>' % (self.resource_id, self.details)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def g(obj, path, default=None):
    """Nested, case-insensitive dict lookup: g(res, 'properties.networkAcls.defaultAction')."""
    cur = obj
    for part in path.split('.'):
        if not isinstance(cur, dict):
            return default
        if part in cur:
            cur = cur[part]
            continue
        lp = part.lower()
        for k, v in cur.items():
            if str(k).lower() == lp:
                cur = v
                break
        else:
            return default
    return default if cur is None else cur


def p(res, path, default=None):
    """Lookup under res['properties']."""
    return g(res, 'properties.' + path, default)


def low(v):
    return str(v).lower() if v is not None else ''


def is_true(v):
    return v is True or low(v) == 'true'


def is_false(v):
    return v is False or low(v) == 'false'


def _id_part(resource_id, key):
    parts = (resource_id or '').split('/')
    for i, part in enumerate(parts):
        if part.lower() == key and i + 1 < len(parts):
            return parts[i + 1]
    return None


def sub_of(resource_id):
    s = _id_part(resource_id, 'subscriptions')
    return s.lower() if s else None


def rg_of(resource_id):
    s = _id_part(resource_id, 'resourcegroups')
    return s.lower() if s else None


def name_of(resource_id):
    return (resource_id or '').rstrip('/').split('/')[-1]


def label(res):
    """'name' (resource group) for finding text."""
    rg = res.get('resourceGroup') or rg_of(res.get('id'))
    return "%s (resource group %s)" % (res.get('name') or name_of(res.get('id')), rg) if rg else (res.get('name') or res.get('id'))


def today():
    return datetime.date.today()


def parse_time(value):
    """Parse an ISO 8601 time or epoch seconds into an aware-agnostic naive UTC datetime."""
    if value is None or value == '':
        return None
    if isinstance(value, (int, float)):
        return datetime.datetime.utcfromtimestamp(value)
    s = str(value).strip().replace('Z', '')
    if '+' in s[10:]:
        s = s[:10] + s[10:].split('+')[0]
    if '.' in s:
        head, frac = s.split('.', 1)
        s = head + '.' + frac[:6]
    for fmt in ('%Y-%m-%dT%H:%M:%S.%f', '%Y-%m-%dT%H:%M:%S', '%Y-%m-%d'):
        try:
            return datetime.datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None


def version_tuple(v):
    out = []
    for part in str(v).replace('-', '.').split('.'):
        digits = ''.join(ch for ch in part if ch.isdigit())
        if digits == '':
            break
        out.append(int(digits))
    return tuple(out)
