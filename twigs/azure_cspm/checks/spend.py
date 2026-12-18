"""Spend checks: what the subscription actually costs, and whether budgets would warn in time.

One Cost Management query per subscription (daily usage cost by service and region) feeds all of them.
Amounts are in the billing currency. Cost data arrives late, often by 8 to 24 hours.
"""
import datetime
import logging
import os

from ..core import check, Finding, NotEvaluated, p, low, parse_time, today
from .cost import BUDGETS, budget_notifies

SERVICE = 'Cost Control'
RECENT_DAYS = 7
NORMAL_DAYS = 28
QUERY = '/subscriptions/%s/providers/Microsoft.CostManagement/query?api-version=2023-11-01'
ANOMALY_ALERTS = '/subscriptions/{sub}/providers/Microsoft.CostManagement/scheduledActions?api-version=2023-11-01'
ANY_REGION = ('', 'none', 'unassigned', 'unknown', 'global', 'intercontinental')
BUDGET_DOC = 'https://learn.microsoft.com/azure/cost-management-billing/costs/tutorial-acm-create-budgets'
ANOMALY_DOC = 'https://learn.microsoft.com/azure/cost-management-billing/understand/analyze-unexpected-charges'
MONTHS = {'monthly': 1, 'billingmonth': 1, 'quarterly': 3, 'billingquarter': 3, 'annually': 12, 'billingannual': 12}


def _setting(name, default):
    value = os.environ.get(name)
    try:
        number = float(value) if value else default
        if number > 0:
            return number
    except ValueError:
        pass
    logging.warning("Ignoring invalid value [%s] of %s; using %s", value, name, default)
    return default


SPIKE_FACTOR = _setting('TWIGS_AZURE_COST_SPIKE_FACTOR', 3.0)     # times the normal daily cost ...
SPIKE_MIN = _setting('TWIGS_AZURE_COST_SPIKE_MIN', 100.0)         # ... and at least this much above it
NEW_SPEND_MIN = _setting('TWIGS_AZURE_COST_NEW_MIN', 50.0)        # in total over the recent days
OVERSIZED_BUDGET = 5                                              # times the actual monthly cost


class Spend(object):
    """Daily usage cost of one subscription. 'recent' is the last RECENT_DAYS days including today,
    'normal' the NORMAL_DAYS days before that. Days without cost count as 0."""
    def __init__(self, rows, currency, end):
        self.currency = currency
        self.days = [end - datetime.timedelta(days=n) for n in range(RECENT_DAYS + NORMAL_DAYS)][::-1]
        self.normal, self.recent = self.days[:NORMAL_DAYS], self.days[NORMAL_DAYS:]
        self.rows = rows                                   # [(day, service, region, cost)]
        self.by_day = dict((d, 0.0) for d in self.days)
        for day, _, _, cost in rows:
            if day in self.by_day:
                self.by_day[day] += cost

    def typical(self):
        return _middle([self.by_day[d] for d in self.normal])

    def high_day(self):
        """A day that was exceeded on only about one day in ten: tolerates regular busy days, ignores rare outliers."""
        values = sorted(self.by_day[d] for d in self.normal)
        return values[int(len(values) * 0.9) - 1]

    def month(self):
        """Usual cost of a month, from the normal period."""
        return sum(self.by_day[d] for d in self.normal) * 30.0 / NORMAL_DAYS

    def totals(self, days, key):
        """{service or region: cost} over days. key: 1 = service, 2 = region"""
        wanted, out = set(days), {}
        for row in self.rows:
            if row[0] in wanted:
                out[row[key]] = out.get(row[key], 0.0) + row[3]
        return out

    def money(self, amount):
        return ('%.2f %s' if amount < 100 else '%.0f %s') % (amount, self.currency)


def _middle(values):
    values = sorted(values)
    n = len(values)
    return (values[n // 2] + values[(n - 1) // 2]) / 2.0


def parse_rows(body):
    """Rows of a Cost Management query result as dicts (column order is not guaranteed)."""
    names = [low(c.get('name')) for c in p(body, 'columns') or []]
    return [dict(zip(names, row)) for row in p(body, 'rows') or []]


def spend(inv, sub):
    key = ('spend', sub)
    if key not in inv._cache:
        end = datetime.datetime.utcnow().date()
        start = end - datetime.timedelta(days=RECENT_DAYS + NORMAL_DAYS - 1)
        body = {'type': 'ActualCost', 'timeframe': 'Custom',
                'timePeriod': {'from': '%sT00:00:00Z' % start, 'to': '%sT23:59:59Z' % end},
                'dataset': {'granularity': 'Daily', 'aggregation': {'totalCost': {'name': 'Cost', 'function': 'Sum'}},
                            'grouping': [{'type': 'Dimension', 'name': 'ServiceName'}, {'type': 'Dimension', 'name': 'ResourceLocation'}],
                            # usage only: a reservation purchase is a planned one-off payment, not a spike
                            'filter': {'dimensions': {'name': 'ChargeType', 'operator': 'In', 'values': ['Usage']}}}}
        rows, currency, url = [], '', QUERY % sub
        while url:
            page = inv.post(url, body) or {}
            for r in parse_rows(page):
                day = datetime.datetime.strptime(str(int(r['usagedate'])), '%Y%m%d').date()
                rows.append((day, r.get('servicename') or 'Unknown service', low(r.get('resourcelocation')), float(r.get('cost') or 0)))
                currency = r.get('currency') or currency
            url = p(page, 'nextLink')
        inv._cache[key] = (True, Spend(rows, currency, end))
    return inv._cache[key][1]


def _spends(inv):
    for sub in inv.sub_ids:
        try:
            yield sub, spend(inv, sub)
        except NotEvaluated as e:
            inv.skip("subscription %s: cost data: %s" % (inv.sub_name(sub), str(e)))


def _top(increase, s, n=3):
    items = sorted(((v, k) for k, v in increase.items() if v > 0), reverse=True)[:n]
    return ', '.join('%s +%s' % (k or 'no region', s.money(v)) for v, k in items)


@check(id='azure-cspm-cost-005', service=SERVICE, rating=4,
       title='Daily cost is far above normal',
       description='On at least one of the last %d days the subscription cost %g times its usual daily amount or more, at least %g (billing currency) above it, and more than on its regular busy days in the %d days before.' % (RECENT_DAYS, SPIKE_FACTOR, SPIKE_MIN, NORMAL_DAYS),
       rationale='Crypto mining and runaway workloads show up as a sudden rise in cost. It is also a sign that remains when the machines look like normal cluster nodes, or were deleted before anyone looked.',
       remediation='Find out what caused it, starting with the services and regions listed, in Cost Management > Cost analysis. If nobody can explain it, treat the subscription as compromised: stop the workloads, find who created them in the activity log and disable that identity. Accept the finding for planned work.',
       references=[ANOMALY_DOC, 'https://learn.microsoft.com/azure/cost-management-billing/costs/quick-acm-cost-analysis'],
       mcsb=['LT-1', 'GS-2'])
def cost_spike(inv):
    for sub, s in _spends(inv):
        typical, limit = s.typical(), s.high_day()
        spikes = [d for d in s.recent if s.by_day[d] >= typical * SPIKE_FACTOR and s.by_day[d] - typical >= SPIKE_MIN and s.by_day[d] > limit]
        if not spikes:
            continue
        worst = max(spikes, key=lambda d: s.by_day[d])
        parts = []
        for key in (1, 2):
            usual, then = s.totals(s.normal, key), s.totals([worst], key)
            parts.append(_top(dict((k, v - usual.get(k, 0.0) / NORMAL_DAYS) for k, v in then.items()), s))
        yield Finding('/subscriptions/%s/cost/daily' % sub,
                      "Subscription %s: %s on %s, normally %s a day; %d day(s) affected: %s. Services: %s. Regions: %s"
                      % (inv.sub_name(sub), s.money(s.by_day[worst]), worst, s.money(typical), len(spikes),
                         ', '.join('%s %s' % (d, s.money(s.by_day[d])) for d in spikes), parts[0], parts[1]))


@check(id='azure-cspm-cost-006', service=SERVICE, rating=3,
       title='New spending in a region or service not used before',
       description='In the last %d days the subscription spent at least %g (billing currency) in a region, or on a service, that had no cost in the %d days before.' % (RECENT_DAYS, NEW_SPEND_MIN, NORMAL_DAYS),
       rationale='Workloads created by an attacker often appear in regions or services the owner does not use. Cost data shows them even if they were deleted before the scan.',
       remediation='Confirm that the new region or service was planned. If not, find who created the resources in the activity log and treat it as a compromise. Limit regions with the "Allowed locations" policy.',
       references=[ANOMALY_DOC, 'https://learn.microsoft.com/azure/governance/policy/samples/built-in-policies'],
       mcsb=['LT-1', 'AM-2'])
def new_spend(inv):
    for sub, s in _spends(inv):
        for key, what in ((1, 'service'), (2, 'region')):
            before, now = s.totals(s.normal, key), s.totals(s.recent, key)
            for name, cost in sorted(now.items()):
                if cost < NEW_SPEND_MIN or before.get(name, 0.0) > 0 or (what == 'region' and name in ANY_REGION):
                    continue
                yield Finding('/subscriptions/%s/cost/%ss/%s' % (sub, what, low(name).replace(' ', '-').replace('/', '-')),
                              "Subscription %s: %s in new %s %s (%s)" % (inv.sub_name(sub), s.money(cost), what, name, _top(_split(s, key, name), s)))


def _split(s, key, name):
    """Recent cost of one service by region, or of one region by service."""
    out, recent = {}, set(s.recent)
    for row in s.rows:
        if row[0] in recent and row[key] == name:
            out[row[3 - key]] = out.get(row[3 - key], 0.0) + row[3]
    return out


# --------------------------------------------------------------------------
# budgets
# --------------------------------------------------------------------------
def budget_expired(b):
    end = parse_time(p(b, 'timePeriod.endDate'))
    return end is not None and end.date() < today()


def _amount(b, path):
    try:
        return float(p(b, path))
    except (TypeError, ValueError):
        return None


def projected(inv, sub, b):
    """Expected cost at the end of the budget period: the Azure forecast if there is one. Otherwise, for a
    monthly budget on the whole subscription, spend so far plus the recent daily average. None if unknown."""
    forecast, current = _amount(b, 'forecastSpend.amount'), _amount(b, 'currentSpend.amount')
    if forecast is not None:
        return max(forecast, current or 0.0)
    if current is None or low(p(b, 'timeGrain')) != 'monthly' or p(b, 'filter') or '/resourcegroups/' in low(b.get('id')):
        return None
    s = spend(inv, sub)
    complete = s.recent[:-2]     # the last two days are usually incomplete
    now = datetime.datetime.utcnow().date()
    days_left = ((now.replace(day=28) + datetime.timedelta(days=4)).replace(day=1) - now).days
    return current + days_left * sum(s.by_day[d] for d in complete) / len(complete)


@check(id='azure-cspm-cost-007', service=SERVICE, rating=3,
       title='Cost is over budget or forecast to exceed it',
       description='Spending has passed the amount of a Cost Management budget, or is expected to do so before the budget period ends.',
       rationale='Azure budgets only send messages, they do not stop spending. If the messages are missed, unexpected cost, including from abuse, keeps growing.',
       remediation='Compare current cost with the previous period in Cost analysis and find out what changed. Stop what is not needed, or raise the budget if the growth is planned.',
       references=[BUDGET_DOC, ANOMALY_DOC],
       mcsb=['GS-2'])
def over_budget(inv):
    for sub, budgets in inv.per_subscription(BUDGETS):
        for b in budgets:
            amount, current = _amount(b, 'amount'), _amount(b, 'currentSpend.amount')
            if not amount or budget_expired(b):
                continue
            unit = p(b, 'currentSpend.unit') or ''
            if current is not None and current > amount:
                yield Finding(b['id'], ("Budget %s: %.2f of %.2f %s already spent (%d%%)"
                                        % (b.get('name'), current, amount, unit, current * 100 / amount)).strip(), subscription_id=sub)
                continue
            try:
                expected = projected(inv, sub, b)
            except NotEvaluated as e:
                inv.skip("budget %s: cost data: %s" % (b.get('name'), str(e)))
                continue
            if expected is None:
                inv.skip("budget %s: Azure has no forecast for it" % b.get('name'))
            elif expected > amount:
                yield Finding(b['id'], "Budget %s: expected to reach %.2f of %.2f %s (%.2f spent so far)"
                              % (b.get('name'), expected, amount, unit, current or 0.0), subscription_id=sub)


def alerts_early(b):
    """Some notification with recipients is sent below 100% of the budget, or on forecast cost."""
    for n in (p(b, 'notifications') or {}).values():
        if not budget_notifies({'properties': {'notifications': {'n': n}}}):
            continue
        try:
            threshold = float(n.get('threshold'))
        except (TypeError, ValueError):
            continue
        if threshold < 100 or (low(n.get('thresholdType')) == 'forecasted' and threshold <= 100):
            return True
    return False


@check(id='azure-cspm-cost-008', service=SERVICE, rating=2,
       title='Budget would not warn in time',
       description='The subscription has a budget with notifications, but it has expired, is at least %d times higher than the actual cost, or only warns once the full amount is spent. Nothing is reported if another budget on the subscription works.' % OVERSIZED_BUDGET,
       rationale='A budget like this looks like a safeguard, but by the time it sends a message, if it ever does, most of the damage is done.',
       remediation='Set the amount a little above the normal monthly cost, extend the end date, and add notifications at about 50% and 80% of actual cost and 100% of forecast cost.',
       references=[BUDGET_DOC],
       mcsb=['GS-2'])
def weak_budget(inv):
    for sub, budgets in inv.per_subscription(BUDGETS):
        # no notifying budget at all is azure-cspm-cost-001
        budgets = [b for b in budgets if '/resourcegroups/' not in low(b.get('id')) and budget_notifies(b)]
        weak, works, unsure = [], False, None
        for b in budgets:
            problems = []
            if budget_expired(b):
                problems.append('expired on %s' % parse_time(p(b, 'timePeriod.endDate')).date())
            if not alerts_early(b):
                problems.append('only warns at 100% or more of actual cost')
            amount, months = _amount(b, 'amount'), MONTHS.get(low(p(b, 'timeGrain')))
            if amount and months and not p(b, 'filter'):
                try:
                    s = spend(inv, sub)
                    usual, monthly = s.month(), amount / months
                    if monthly >= usual * OVERSIZED_BUDGET and monthly - usual >= SPIKE_MIN:
                        problems.append('%s a month, but the usual cost is %s' % (s.money(monthly), s.money(usual)))
                except NotEvaluated as e:
                    unsure = str(e)
            if problems:
                weak.append((b, problems))
            else:
                works = True
        if works:
            if unsure:
                inv.skip("subscription %s: budget amount not compared with cost: %s" % (inv.sub_name(sub), unsure))
            continue
        for b, problems in weak:
            yield Finding(b['id'], "Budget %s: %s" % (b.get('name'), '; '.join(problems)), subscription_id=sub)


@check(id='azure-cspm-cost-009', service=SERVICE, rating=2,
       title='No cost anomaly alert',
       description='No enabled anomaly alert rule exists in Cost Management for the subscription.',
       rationale='Azure compares daily cost with past patterns and can send a message when it looks unusual. It is free, needs no threshold, and can catch abuse long before a monthly budget does.',
       remediation='In Cost Management > Cost alerts, add an alert of type Anomaly for the subscription, and send it to a mailbox the security and finance teams read.',
       references=[ANOMALY_DOC],
       mcsb=['LT-1', 'GS-2'])
def anomaly_alert(inv):
    for sub, actions in inv.per_subscription(ANOMALY_ALERTS):
        good = False
        for a in actions:
            end = parse_time(p(a, 'schedule.endDate'))
            if low(a.get('kind')) == 'insightalert' and low(p(a, 'status') or 'Enabled') == 'enabled' and (end is None or end.date() >= today()):
                good = True
        if not good:
            yield Finding('/subscriptions/%s/providers/Microsoft.CostManagement/scheduledActions' % sub,
                          "Subscription %s has no enabled cost anomaly alert" % inv.sub_name(sub))
