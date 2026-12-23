import sys
import os
import subprocess
import tempfile
import traceback
import re
from xml.dom import minidom
try:
    from urllib.parse import urlparse
except (ImportError,ValueError):
    from urlparse import urlparse
import socket
import logging
import yaml
from . import fingerprint 
from . import ssl_audit 
from .dast_plugins import zap as zap 
from .easm.tech_stack import check_tech_stack

def get_inventory(args):
    if args.planfile:
        with open(args.planfile) as f:
            plan = yaml.safe_load(f)
            url = plan['env']['contexts'][0]['urls'][0]
            args.url = url

    v = urlparse(args.url)
    if not v.scheme or not v.netloc:
        logging.error("Invalid input url "+args.url)
        exit(1)

    hostname = v.hostname
    hostip = socket.gethostbyname(hostname)

    asset_id = args.url.replace('/','').replace(':','-')

    asset_data = {}
    asset_data['id'] = asset_id
    asset_data['name'] = args.url if args.assetname is None else args.assetname
    asset_data['type'] = 'Web Application'
    asset_data['owner'] = args.handle
    asset_tags = ["DISCOVERY_TYPE:Unauthenticated"]
    asset_data['tags'] = asset_tags
    asset_data['products'] = []

    if not getattr(args, 'no_tech_stack', False):
        # Products (with versions, e.g. 'Next.js 15.1.0') for the backend's
        # CVE mapping - ZAP reports alerts only, never a product inventory.
        # The check's SRI / mixed-content findings are dropped: ZAP's passive
        # rules report both already.
        logging.info("Running technology stack detection for "+args.url)
        try:
            check_tech_stack(hostname, asset_data['products'], asset_tags, asset_id, url=args.url)
        except Exception as e:
            logging.error("Technology stack detection failed for %s: %s", args.url, str(e))
        if asset_data['products']:
            logging.info("Detected products: %s", ', '.join(asset_data['products']))

    zap_issues = zap.run_zap(args, asset_id)
    asset_data['config_issues'] = zap_issues

    if not args.no_ssl_audit:
        logging.info("Running SSL audit for "+args.url)
        ssl_audit_findings = ssl_audit.run_ssl_audit(args.url, asset_id)
        if not args.include_info:
            flist = []
            for f in ssl_audit_findings:
                if f['rating'] != '1':
                    flist.append(f)
            ssl_audit_findings = flist
        asset_data['config_issues'] = asset_data['config_issues'] + ssl_audit_findings if 'config_issues' in asset_data else ssl_audit_findings

    if ('products' not in asset_data or len(asset_data['products']) == 0) and len(asset_data['config_issues']) == 0:
        logging.warning("Nothing to report for: "+args.url)
        return None
    return [ asset_data ]
