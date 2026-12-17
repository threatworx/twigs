"""Runs all Azure CSPM checks for every subscription the az CLI login can see."""
import logging
import traceback
from collections import OrderedDict

from .az import Az, AzError
from .core import CHECKS, NotEvaluated, low
from .inventory import Inventory
from . import checks  # noqa: F401  (registers checks)
from .checks.compute import cyclecloud

INACTIVE_STATES = ('disabled', 'deleted', 'expired')


class ScanResult(object):
    def __init__(self):
        self.subscriptions = OrderedDict()   # sub id -> {'id','name','tenantId'}
        self.scanned = []                    # sub ids whose tenant was scanned
        self.failed = []                     # sub ids that could not be scanned
        self.findings = []                   # (check, finding)
        self.cyclecloud = set()              # sub ids where Azure CycleCloud was found
        self.not_evaluated = OrderedDict()   # check id -> [reason]
        self.partial = OrderedDict()         # check id -> [reason]
        self.evaluated = set()               # (check id, tenant id) that ran
        self.tenants = OrderedDict()         # tenant id -> {'name', 'entra': bool}


def discover(az, wanted=None):
    try:
        subs = az.run(['account', 'list', '--refresh'])
    except AzError as e:
        logging.warning("Unable to refresh subscription list from Azure (%s); using subscriptions cached at 'az login'", str(e))
        subs = az.run(['account', 'list'])
    out = OrderedDict()
    for s in subs or []:
        if low(s.get('state')) in INACTIVE_STATES or not s.get('id'):
            continue
        sid = low(s['id'])
        out[sid] = {'id': sid, 'name': s.get('name') or sid, 'tenantId': low(s.get('tenantId') or s.get('homeTenantId'))}
    if wanted:
        wanted = [low(w) for w in wanted]
        picked = OrderedDict((k, v) for k, v in out.items() if k in wanted or low(v['name']) in wanted)
        found = set(picked) | set(low(v['name']) for v in picked.values())
        for w in wanted:
            if w not in found:
                logging.warning("Subscription [%s] is not visible to the current az login and will not be scanned", w)
        out = picked
    tenants = sorted(set(v['tenantId'] for v in out.values()))
    logging.info("Found %d enabled subscription(s) in %d tenant(s): %s", len(out), len(tenants),
                 ', '.join('%s (%s)' % (v['name'], v['id']) for v in out.values()))
    return list(out.values())


def _use_tenant(az, tenant_id, subs, current):
    """Make a subscription of tenant_id the active az context (az rest uses its tenant)."""
    if current and low(current.get('tenantId')) == tenant_id:
        return True
    for s in subs:
        try:
            az.run(['account', 'set', '--subscription', s['id']], parse=False)
            shown = az.run(['account', 'show']) or {}
            if low(shown.get('id')) == s['id']:
                return True
            logging.warning("Active subscription is [%s] after switching to [%s]", shown.get('id'), s['id'])
        except AzError as e:
            logging.warning("Unable to switch to subscription %s (%s): %s", s['name'], s['id'], str(e))
    return False


def _run_check(chk, inv, result):
    inv.current_check = chk.id
    before = len(inv.skips)
    try:
        found = list(chk.fn(inv) or [])
    except (NotEvaluated, AzError) as e:
        result.not_evaluated.setdefault(chk.id, []).append(str(e))
        logging.debug("Not evaluated [%s]: %s", chk.id, str(e))
        return
    except Exception as e:
        result.not_evaluated.setdefault(chk.id, []).append("internal error: %s" % str(e))
        logging.error("Azure CSPM check %s failed: %s", chk.id, str(e))
        logging.debug(traceback.format_exc())
        return
    result.evaluated.add((chk.id, inv.tenant_id))
    for reason in [r for _, r in inv.skips[before:]]:
        result.partial.setdefault(chk.id, []).append(reason)
    for f in found:
        if chk.scope == 'tenant':
            f.tenant_id = f.tenant_id or inv.tenant_id
        elif f.subscription_id not in inv.sub_ids:
            continue  # resource outside the scanned subscriptions
        result.findings.append((chk, f))


def run(wanted_subscriptions=None):
    az = Az()
    cloud = az.init_cloud()
    logging.info("Using Azure cloud [%s] (Resource Manager endpoint %s)", cloud, az.arm)
    try:
        current = az.run(['account', 'show'])
    except AzError as e:
        logging.error("Azure CLI is not logged in (%s). Run 'az login' first.", str(e))
        return None
    subs = discover(az, wanted_subscriptions)
    result = ScanResult()
    for s in subs:
        result.subscriptions[s['id']] = s
    if not subs:
        return result

    by_tenant = OrderedDict()
    for s in subs:
        by_tenant.setdefault(s['tenantId'], []).append(s)
    # scan the tenant of the current login first so no context switch is needed for single-tenant logins
    order = sorted(by_tenant, key=lambda t: 0 if current and low(current.get('tenantId')) == t else 1)
    switched = False
    for tid in order:
        tsubs = by_tenant[tid]
        logging.info("Scanning tenant %s: %d subscription(s)", tid, len(tsubs))
        if not _use_tenant(az, tid, tsubs, None if switched else current):
            logging.error("Unable to use any subscription of tenant %s; skipping %d subscription(s)", tid, len(tsubs))
            result.failed.extend(s['id'] for s in tsubs)
            continue
        switched = switched or not (current and low(current.get('tenantId')) == tid)
        inv = Inventory(az, tid, tsubs)
        try:
            inv.type_counts()
        except NotEvaluated as e:
            logging.error("Azure Resource Graph is not usable for tenant %s (%s); skipping %d subscription(s)", tid, str(e), len(tsubs))
            result.failed.extend(s['id'] for s in tsubs)
            continue
        for chk in CHECKS:
            _run_check(chk, inv, result)
        result.scanned.extend(s['id'] for s in tsubs)
        entra = any((c.id, tid) in result.evaluated for c in CHECKS if c.scope == 'tenant')
        name = None
        if entra:
            try:
                org = (inv.graph('/v1.0/organization?$select=displayName') or {}).get('value') or []
                name = org[0].get('displayName') if org else None
            except NotEvaluated:
                pass
        result.tenants[tid] = {'name': name, 'entra': entra}
        try:
            cc = cyclecloud(inv)
            result.cyclecloud.update(cc.subscriptions)
            if cc.subscriptions:
                logging.info("Found Azure CycleCloud: %d server(s), %d cluster node resource(s)", len(cc.servers), len(cc.nodes))
        except NotEvaluated:
            pass
        logging.debug("Tenant %s scanned with %d az call(s) so far", tid, az.calls)

    if switched and current and current.get('id'):
        try:
            az.run(['account', 'set', '--subscription', current['id']], parse=False)
        except AzError:
            logging.warning("Unable to restore the original az subscription context [%s]", current.get('id'))
    logging.info("Azure CSPM scan used %d az call(s)", az.calls)
    return result


def log_summary(result):
    by_check = {}
    for chk, _ in result.findings:
        by_check[chk.id] = by_check.get(chk.id, 0) + 1
    for chk in CHECKS:
        logging.debug("%-30s %4d finding(s)  %s", chk.id, by_check.get(chk.id, 0), chk.title)
    logging.info("Azure CSPM: %d check(s), %d finding(s), %d of %d subscription(s) scanned",
                 len(CHECKS), len(result.findings), len(result.scanned), len(result.subscriptions))
    if result.failed:
        logging.warning("Subscriptions not scanned: %s", ', '.join(
            '%s (%s)' % (result.subscriptions[s]['name'], s) for s in result.failed))
    if result.not_evaluated:
        logging.warning("%d check(s) could not be evaluated (missing permission or API unavailable):", len(result.not_evaluated))
        for cid, reasons in result.not_evaluated.items():
            logging.warning("  %s: %s", cid, reasons[0])
    if result.partial:
        logging.info("%d check(s) were only partially evaluated (run with -v for details)", len(result.partial))
        for cid, reasons in result.partial.items():
            for r in reasons[:5]:
                logging.debug("  partial %s: %s", cid, r)
