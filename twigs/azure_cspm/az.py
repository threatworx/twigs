"""Thin wrapper around the Azure CLI.

Everything the Azure CSPM checks need goes through 'az':
  * az rest   - ARM REST, Azure Resource Graph, ARM batch and Microsoft Graph calls
  * az account / az cloud - discovery of subscriptions, tenant and cloud endpoints

Calls are blocking, never use a shell, and retry on throttling (HTTP 429).
"""
import json
import logging
import os
import shutil
import subprocess
import tempfile
import time

ARG_API = '2022-10-01'
BATCH_API = '2020-06-01'
ARG_PAGE = 1000
ARG_MAX_SUBS = 1000
BATCH_SIZE = 200


class AzError(Exception):
    """kind: denied | notfound | throttled | auth | error"""
    def __init__(self, message, kind='error'):
        Exception.__init__(self, message)
        self.kind = kind


def _classify(text):
    s = (text or '').lower()
    if '429' in s or 'too many requests' in s or 'toomanyrequests' in s or 'throttl' in s:
        return 'throttled'
    if ("az login" in s or 'aadsts' in s or 'invalidauthenticationtoken' in s
            or ('token' in s and 'expired' in s)):
        return 'auth'
    if ('authorizationfailed' in s or 'forbidden' in s or '(403)' in s or 'authorization_requestdenied' in s
            or 'does not have authorization' in s or 'insufficient privileges' in s or 'accessdenied' in s
            or 'unauthorized' in s or ' 403' in s):
        return 'denied'
    if 'notfound' in s or '(404)' in s or 'not found' in s or ' 404' in s:
        return 'notfound'
    return 'error'


def _status_kind(code):
    if code == 429:
        return 'throttled'
    if code in (401, 403):
        return 'denied'
    if code == 404:
        return 'notfound'
    return 'error'


def _first_line(text):
    for line in (text or '').splitlines():
        if line.strip():
            return line.strip()[:500]
    return ''


class Az(object):
    def __init__(self):
        self.calls = 0
        self.retry_delay = float(os.environ.get('TWIGS_AZ_RETRY_DELAY', '2'))
        self.max_retries = 5
        self.batch_ok = True
        self._cmd = self._find_az()
        self.arm = None
        self.graph = None
        self.kv_suffix = None

    @staticmethod
    def _find_az():
        path = shutil.which('az') or 'az'
        if os.name == 'nt' and path.lower().endswith(('.cmd', '.bat')):
            return ['cmd', '/c', path]
        return [path]

    # ------------------------------------------------------------------
    def run(self, args, subscription=None, parse=True):
        cmd = self._cmd + list(args)
        if subscription:
            cmd += ['--subscription', subscription]
        if '--output' not in args and '-o' not in args:
            cmd += ['--output', 'json']
        cmd += ['--only-show-errors']
        delay = self.retry_delay
        for attempt in range(self.max_retries + 1):
            self.calls += 1
            try:
                proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      universal_newlines=True)
            except OSError as e:
                raise AzError("Unable to run Azure CLI (az): %s" % str(e), 'error')
            if proc.returncode == 0:
                out = proc.stdout.strip()
                if not parse:
                    return out
                if not out:
                    return None
                try:
                    return json.loads(out)
                except ValueError:
                    raise AzError("Unable to parse output of az %s" % ' '.join(args[:3]), 'error')
            kind = _classify(proc.stderr)
            if kind == 'throttled' and attempt < self.max_retries:
                logging.debug("Azure throttled request (az %s); retrying in %.0fs", ' '.join(args[:2]), delay)
                time.sleep(delay)
                delay = min(delay * 2, 60)
                continue
            raise AzError(_first_line(proc.stderr) or ("az %s failed" % ' '.join(args[:3])), kind)

    def rest(self, method, url, body=None, resource=None):
        if url.startswith('/'):
            url = self.arm + url
        args = ['rest', '--method', method, '--url', url]
        tmp = None
        try:
            if body is not None:
                fd, tmp = tempfile.mkstemp(suffix='.json')
                with os.fdopen(fd, 'w') as f:
                    json.dump(body, f)
                args += ['--body', '@' + tmp, '--headers', 'Content-Type=application/json']
            if resource:
                args += ['--resource', resource]
            return self.run(args)
        finally:
            if tmp:
                try:
                    os.remove(tmp)
                except OSError:
                    pass

    def rest_list(self, url, resource=None):
        """GET a collection, following nextLink / @odata.nextLink."""
        items = []
        while url:
            r = self.rest('get', url, resource=resource) or {}
            items.extend(r.get('value') or [])
            url = r.get('nextLink') or r.get('@odata.nextLink')
        return items

    # ------------------------------------------------------------------
    def init_cloud(self):
        cloud = self.run(['cloud', 'show']) or {}
        ep = cloud.get('endpoints') or {}
        self.arm = (ep.get('resourceManager') or 'https://management.azure.com/').rstrip('/')
        self.graph = (ep.get('microsoftGraphResourceId') or 'https://graph.microsoft.com/').rstrip('/')
        self.kv_suffix = ((cloud.get('suffixes') or {}).get('keyvaultDns') or '.vault.azure.net').lstrip('.')
        return cloud.get('name')

    def arg(self, query, subscriptions):
        """Azure Resource Graph query across subscriptions, all pages."""
        rows = []
        url = '/providers/Microsoft.ResourceGraph/resources?api-version=' + ARG_API
        subs = list(subscriptions)
        for i in range(0, len(subs), ARG_MAX_SUBS):
            skip = None
            while True:
                options = {'$top': ARG_PAGE, 'resultFormat': 'objectArray'}
                if skip:
                    options['$skipToken'] = skip
                r = self.rest('post', url, {'subscriptions': subs[i:i + ARG_MAX_SUBS],
                                            'query': query, 'options': options}) or {}
                rows.extend(r.get('data') or [])
                skip = r.get('$skipToken')
                if not skip:
                    break
        return rows

    def batch_get(self, paths):
        """GET many ARM paths. Returns {path: (status_kind or 'ok', body)}.
        Uses the ARM batch endpoint, falling back to one call per path."""
        out = {}
        pending = list(dict.fromkeys(paths))
        if self.batch_ok and len(pending) > 1:
            for i in range(0, len(pending), BATCH_SIZE):
                chunk = pending[i:i + BATCH_SIZE]
                reqs = [{'httpMethod': 'GET', 'name': str(n), 'url': self.arm + path if path.startswith('/') else path}
                        for n, path in enumerate(chunk)]
                try:
                    r = self.rest('post', '/batch?api-version=' + BATCH_API, {'requests': reqs}) or {}
                except AzError as e:
                    logging.debug("ARM batch request failed (%s); using individual requests", str(e))
                    self.batch_ok = False
                    break
                responses = r.get('responses')
                if not isinstance(responses, list):
                    logging.debug("ARM batch returned no responses; using individual requests")
                    self.batch_ok = False
                    break
                for resp in responses:
                    try:
                        path = chunk[int(resp.get('name'))]
                    except (TypeError, ValueError, IndexError):
                        continue
                    code = int(resp.get('httpStatusCode') or 0)
                    if 200 <= code < 300:
                        out[path] = ('ok', resp.get('content'))
                    elif code != 429:
                        out[path] = (_status_kind(code), resp.get('content'))
        for path in pending:
            if path in out:
                continue
            try:
                out[path] = ('ok', self.rest('get', path))
            except AzError as e:
                out[path] = (e.kind, str(e))
        return out
