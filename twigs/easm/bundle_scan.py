"""Version detection for JavaScript frameworks/libraries compiled into a
site's own bundles (webpack, Vite/rollup, esbuild, turbopack, Angular CLI),
where the CDN-URL / filename / leading-banner checks in tech_stack find
nothing: the library sits inside a hashed file such as main-3f2a1c.js and
the minifier has stripped or relocated its banner.

Each bundle is read in full (bounded) and checked three ways:

  * code signatures - the version literal as it survives minification,
    anchored on code specific to that library so other libraries' version
    strings in the same bundle never match. Some minifiers hoist the literal
    into a variable (Vue 2.7, Angular 15); those signatures capture the
    variable and resolve it.
  * legal comments - /*! ... */ and /** @license ... */ blocks, which Vite
    keeps inline and esbuild collects at the end of the bundle.
  * webpack's extracted <bundle>.LICENSE.txt, fetched only when the bundle
    points to it ("For license information please see ...").

Every signature was taken from real production builds - see
tests/test_easm_bundle_scan.py for the versions and bundlers covered.
Results are products only ("react 18.3.1", "Next.js 15.1.0"); the backend
maps them to CVEs. A versionless entry for the same product (from
X-Powered-By or builtwith) is replaced by the versioned one.
"""
import re
import logging
from urllib.parse import urljoin, urlparse

import requests

from .constants import HTTP_TIMEOUT, USER_AGENT
from .util import _add_product, get_registered_domain

MAX_BUNDLE_FETCHES = 10
MAX_BUNDLE_BYTES = 3 * 1024 * 1024
MAX_TOTAL_BYTES = 12 * 1024 * 1024
MAX_LICENSE_FETCHES = 4
MAX_LICENSE_BYTES = 256 * 1024
MAX_LEGAL_COMMENTS = 300
# tech_stack.JS_CONTENT_PATTERNS (leading banners) are checked against each
# bundle's first 8 KB only, exactly as before this module existed - some are
# too loose for whole files or LICENSE.txt (e.g. "React v0.20.2" is React's
# scheduler package).
BANNER_PREFIX_BYTES = 8192

_VER = r'(\d{1,2}\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?)'
_QVER = r'"' + _VER + r'"'
_ID = r'([\w$]+)'

NEXTJS = 'Next.js'

# (product, regex, kind). kind 'v': group 1 is the version. kind 'id':
# group 1 is a variable holding the version, resolved via _resolve_var.
CODE_SIGNATURES = [
    # Next.js 13+ App Router: window.next={version:"15.1.0",appDir:!0}
    (NEXTJS, re.compile(r'window\.next\s*=\s*\{\s*version\s*:\s*' + _QVER), 'v'),
    # Next.js 10-11 Pages Router: window.__NEXT_DATA__=A;t.version="10.2.3"
    (NEXTJS, re.compile(r'__NEXT_DATA__\s*=\s*[\w$]+\s*[;,]\s*[\w$]+\.version\s*=\s*' + _QVER), 'v'),
    # Next.js 12 Pages Router: t.version="12.3.4",t.router=p
    (NEXTJS, re.compile(r'[\w$]+\.version\s*=\s*' + _QVER + r'\s*[,;]\s*[\w$]+\.router\s*='), 'v'),
    # Next.js 13+ Pages Router: G="14.2.15",z=(0,v.default)() - the client's
    # version constant, declared right before its mitt() event emitter.
    (NEXTJS, re.compile(r'[\w$]+\s*=\s*' + _QVER + r'\s*,\s*[\w$]+\s*=\s*\(0\s*,\s*[\w$]+\.default\)\(\)'), 'v'),

    # React 16-19: react-dom's devtools injection object.
    ('react', re.compile(r'version\s*:\s*' + _QVER + r'\s*,\s*rendererPackageName\s*:\s*"react-dom"'), 'v'),

    # jQuery 1.12-4.0, webpack/terser: fn=prototype={jquery:"3.7.1",constructor:
    ('jquery', re.compile(r'jquery\s*:\s*' + _QVER + r'\s*,\s*constructor\s*:'), 'v'),
    # jQuery, Vite/esbuild and the prebuilt jquery.min.js: the version var is
    # declared right before the jQuery function, var t="3.7.1",l=/HTML$/i,
    # ce=function(e,t){return new ce.fn.init(e,t)}
    ('jquery', re.compile(_QVER + r'\s*,\s*(?:[\w$]+\s*=\s*/HTML\$/i\s*,\s*)?([\w$]+)\s*=\s*function\s*\(\s*[\w$]+\s*,\s*[\w$]+\s*\)\s*\{\s*return\s+new\s+\2\.fn\.init\('), 'v'),

    # Vue 2.6/2.7: Vue.version is set right after FunctionalRenderContext is
    # defined - as a literal (2.6, and 2.7 via webpack) or a variable (2.7
    # via Vite/esbuild).
    ('vue', re.compile(r'FunctionalRenderContext["\']\s*,\s*\{\s*value\s*:\s*[\w$]+\s*\}\s*\)\s*[,;]\s*[\w$]+\.version\s*=\s*' + _QVER), 'v'),
    ('vue', re.compile(r'FunctionalRenderContext["\']\s*,\s*\{\s*value\s*:\s*[\w$]+\s*\}\s*\)\s*[,;]\s*[\w$]+\.version\s*=\s*' + _ID + r'\s*[,;]'), 'id'),
    # Vue 3.0-3.5: runtime-dom's version constant is followed by its svg
    # namespace / document / trustedTypes setup. (Vite tree-shakes the
    # constant in 3.4+ when the app never reads it; the @vue/* banner below
    # still gives the version there.)
    ('vue', re.compile(r'[\w$]+\s*=\s*"(3\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?)"\s*[,;]\s*(?:(?:var|let|const)\s+)?(?:[\w$]+\s*,\s*)?[\w$]+\s*=\s*'
                       r'(?:"http://www\.w3\.org/2000/svg"|typeof\s+document\s*<\s*"u"|"undefined"\s*!==?\s*typeof\s+document'
                       r'|typeof\s+window\s*<\s*"u"\s*&&\s*window\.trustedTypes|"undefined"\s*!==?\s*typeof\s+window\s*&&\s*window\.trustedTypes)'), 'v'),

    # Angular 17+: the root component's ng-version attribute literal.
    ('angular', re.compile(r'\[\s*"ng-version"\s*,\s*' + _QVER + r'\s*\]'), 'v'),
    # Angular <=16: ["ng-version",kv.full] with kv=new Version("15.2.10").
    ('angular', re.compile(r'\[\s*"ng-version"\s*,\s*' + _ID + r'\.full\s*\]'), 'id'),
]

# Checked only against legal comments and LICENSE.txt files - never against
# code, where these phrases could occur in unrelated strings.
BANNER_SIGNATURES = [
    ('jquery', re.compile(r'jQuery(?: JavaScript Library)? v' + _VER)),
    # React 16/17 only (18+ banners carry no version). The file-name anchor
    # keeps the scheduler's "@license React v0.20.2" banner out.
    ('react', re.compile(r'@license React v' + _VER + r'[\s*]+react-dom\.production')),
    ('vue', re.compile(r'Vue\.js v' + _VER)),
    ('vue', re.compile(r'@vue/(?:runtime-dom|runtime-core|reactivity|shared) v' + _VER)),
    ('angular', re.compile(r'@license Angular v' + _VER)),
]

# Server-rendered Angular pages carry the attribute in the HTML itself.
_NG_VERSION_HTML_RE = re.compile(r'\bng-version\s*=\s*["\']' + _VER + r'["\']')

# Plausible major versions, a guard against a signature ever matching junk.
_MAJOR_RANGE = {NEXTJS: (9, 30), 'react': (15, 30), 'jquery': (1, 9), 'vue': (2, 9), 'angular': (2, 40)}

# Versionless names other sources (X-Powered-By, builtwith) use for the
# same product; replaced once a version is known.
_BARE_ALIASES = {
    NEXTJS: re.compile(r'^next\.?js$', re.I),
    'react': re.compile(r'^react(?:\.?js)?$', re.I),
    'jquery': re.compile(r'^jquery$', re.I),
    'vue': re.compile(r'^vue(?:\.?js)?$', re.I),
    'angular': re.compile(r'^angular$', re.I),     # not AngularJS (1.x)
}

_NEXTJS_MARKERS = ('/_next/static/', '__NEXT_DATA__', 'self.__next_f')

_SCRIPT_SRC_RE = re.compile(r'<script\b[^>]*?\bsrc\s*=\s*["\']([^"\']+)["\']', re.I)
_PRELOAD_SCRIPT_RE = re.compile(
    r'<link\b(?=[^>]*\b(?:as\s*=\s*["\']script["\']|rel\s*=\s*["\']modulepreload["\']))[^>]*?\bhref\s*=\s*["\']([^"\']+)["\']', re.I)
# Files that never carry a library: polyfills, bundler runtimes, Next.js
# build manifests.
_SKIP_RE = re.compile(
    r'/(?:polyfills|webpack|turbopack)[-.][^/]*\.js$|/runtime[-.][^/]*\.js$|/_(?:build|ssg|clientMiddleware)Manifest\.js$', re.I)
# Most likely carriers first: entry bundles and vendor/framework chunks.
_PRIORITY_RE = re.compile(r'/(?:main|framework|vendor|vendors|chunk-vendors|index|app)[-.~][^/]*\.js$', re.I)
_LOW_PRIORITY_RE = re.compile(r'/chunks/pages/', re.I)

_LEGAL_COMMENT_RE = re.compile(r'/\*[!*][\s\S]*?\*/')
_LICENSE_REF_RE = re.compile(r'For license information please see ([^\s*"\']+?\.LICENSE\.txt)')


def _fetch(url, max_bytes):
    try:
        resp = requests.get(url, timeout=HTTP_TIMEOUT, verify=False, stream=True,
                            headers={'User-Agent': USER_AGENT})
        if resp.status_code != 200:
            resp.close()
            return None
        buf = b''
        for chunk in resp.iter_content(chunk_size=65536):
            buf += chunk
            if len(buf) >= max_bytes:
                break
        resp.close()
        return buf[:max_bytes].decode('utf-8', errors='replace')
    except requests.exceptions.RequestException:
        return None


def _site_key(netloc):
    host = netloc.split('@')[-1].split(':')[0].lower()
    return get_registered_domain(host) if host else ''


def candidate_scripts(html, base_url, skip_urls=()):
    """Script and preloaded-script URLs on the page, in fetch order: the site's
    own entry/vendor bundles first, then its other scripts, then third-party
    ones (analytics, tag managers, widgets) last."""
    site = _site_key(urlparse(base_url).netloc)
    seen = set(skip_urls)
    tiers = ([], [], [], [])
    for rx in (_SCRIPT_SRC_RE, _PRELOAD_SCRIPT_RE):
        for src in rx.findall(html):
            src = src.strip().replace('&amp;', '&')
            if not src or src.startswith(('data:', 'javascript:', 'blob:')):
                continue
            url = urljoin(base_url, src)
            if not url.startswith(('http://', 'https://')) or url in seen:
                continue
            seen.add(url)
            path = urlparse(url).path
            if _SKIP_RE.search(path):
                continue
            own = _site_key(urlparse(url).netloc) == site or '/_next/static/' in path
            if not own:
                tiers[3].append(url)
            elif _PRIORITY_RE.search(path):
                tiers[0].append(url)
            elif _LOW_PRIORITY_RE.search(path):
                tiers[2].append(url)
            else:
                tiers[1].append(url)
    return tiers[0] + tiers[1] + tiers[2] + tiers[3]


def _resolve_var(content, name):
    """The string a minified variable is assigned - "3.7.1" or new X("15.2.10")
    - provided every assignment of that name in the file agrees."""
    rx = re.compile(r'(?<![\w$.])' + re.escape(name) + r'\s*=\s*(?:new\s+[\w$]+\(\s*)?' + _QVER)
    values = set(rx.findall(content))
    return values.pop() if len(values) == 1 else None


# React's prebuilt UMD files tag release builds, e.g. 18.3.1 declares itself
# "18.3.1-next-f1338f8080-20240426". Canary / rc tags are kept as found: they
# are real, different builds (Next.js' App Router runs its own vendored React
# canary, not the app's react package).
_REACT_UMD_TAG_RE = re.compile(r'-next-[0-9a-f]+-\d{8}$')


def _normalize(product, version):
    if product == 'react':
        return _REACT_UMD_TAG_RE.sub('', version)
    return version


def _plausible(product, version):
    lo, hi = _MAJOR_RANGE.get(product, (0, 99))
    try:
        return lo <= int(version.split('.')[0]) <= hi
    except ValueError:
        return False


def _match_code(content, found):
    for product, rx, kind in CODE_SIGNATURES:
        if product in found:
            continue
        for m in rx.finditer(content):
            version = m.group(1) if kind == 'v' else _resolve_var(content, m.group(1))
            if version and _plausible(product, version):
                found[product] = _normalize(product, version)
                break


def _match_banners(text, found):
    for product, rx in BANNER_SIGNATURES:
        if product not in found:
            m = rx.search(text)
            if m and _plausible(product, m.group(1)):
                found[product] = _normalize(product, m.group(1))


def _legal_comments(content):
    out = []
    for i, m in enumerate(_LEGAL_COMMENT_RE.finditer(content)):
        if i >= MAX_LEGAL_COMMENTS:
            break
        out.append(m.group(0))
    return '\n'.join(out)


def set_versioned_product(products, product, version):
    """Records '<product> <version>' (or the bare name when version is None),
    replacing any versionless entry for the same product."""
    alias = _BARE_ALIASES.get(product)
    bare = [i for i, p in enumerate(products)
            if (alias.match(p.strip()) if alias else p.strip().lower() == product.lower())]
    if not version:
        if not bare and not any(p.lower().startswith(product.lower() + ' ') for p in products):
            _add_product(products, product)
        return
    entry = '%s %s' % (product, version)
    if bare:
        products[bare[0]] = entry
        for i in reversed(bare[1:]):
            del products[i]
        # drop an exact duplicate that may already have been present
        dupes = [i for i, p in enumerate(products) if p == entry]
        for i in reversed(dupes[1:]):
            del products[i]
    else:
        _add_product(products, entry)


def scan_bundles(html, base_url, products, powered_by='', skip_urls=(), banner_patterns=()):
    """Detects libraries compiled into the page's bundles and adds them to
    `products`. skip_urls: scripts already resolved from their URL (CDN /
    versioned filename). banner_patterns: (name, regex) leading-banner
    patterns, checked against each bundle's first 8 KB only. Returns
    {product: version} for what the signatures found."""
    html = html or ''
    found = {}
    leading = {}
    m = _NG_VERSION_HTML_RE.search(html)
    if m and _plausible('angular', m.group(1)):
        found['angular'] = m.group(1)

    fetched = total = licenses = 0
    for url in candidate_scripts(html, base_url, skip_urls):
        if fetched >= MAX_BUNDLE_FETCHES or total >= MAX_TOTAL_BYTES:
            break
        content = _fetch(url, min(MAX_BUNDLE_BYTES, MAX_TOTAL_BYTES - total))
        fetched += 1
        if not content:
            continue
        total += len(content)
        _match_code(content, found)
        _match_banners(_legal_comments(content), found)
        prefix = content[:BANNER_PREFIX_BYTES]
        for name, rx in banner_patterns:
            lm = rx.search(prefix)
            if lm and name not in leading:
                leading[name] = lm.group(1)
        ref = _LICENSE_REF_RE.search(content[:512])
        if ref and licenses < MAX_LICENSE_FETCHES:
            licenses += 1
            text = _fetch(urljoin(url, ref.group(1)), MAX_LICENSE_BYTES)
            if text:
                _match_banners(text, found)

    is_next = 'next.js' in (powered_by or '').lower() or any(mk in html for mk in _NEXTJS_MARKERS)
    if is_next and NEXTJS not in found:
        logging.debug("Next.js detected on [%s] but no version found in its bundles", base_url)
        set_versioned_product(products, NEXTJS, None)
    for product, version in found.items():
        set_versioned_product(products, product, version)
    for name, version in leading.items():
        if name not in found:               # a signature match wins
            _add_product(products, '%s %s' % (name, version))
    if found:
        logging.debug("Bundle scan on [%s] (%d file(s), %d bytes): %s", base_url, fetched, total,
                      ', '.join('%s %s' % kv for kv in found.items()))
    return found
