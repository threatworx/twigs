import os
import json
import logging
import subprocess
import requests

def query_az(query):
    if os.name == 'nt':
        query = query + " 2>NUL"
    else:
        query = query + " 2>/dev/null"
    json_cis=os.popen(query).read()
    return json.loads(json_cis)

def _run_az(cmd):
    """Run an az command and wait for it to finish. Returns (returncode, stdout, stderr)."""
    out = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return out.returncode, out.stdout.strip(), out.stderr.strip()

def set_subscription(subid, subname):
    """Make subid the active Azure CLI subscription. Blocks until the switch is done and
    verifies it with 'az account show'. Returns True on success, False otherwise."""
    try:
        rc, _, err = _run_az('az account set --subscription "%s" --only-show-errors' % subid)
        if rc != 0:
            logging.error("Unable to switch to subscription [%s] (%s): %s", subname, subid, err)
            return False
        rc, active, err = _run_az('az account show --query id --output tsv --only-show-errors')
        if rc != 0 or active.lower() != subid.lower():
            logging.error("Active subscription is [%s] after switching to [%s] (%s) %s", active, subname, subid, err)
            return False
        return True
    except Exception as e:
        logging.error("Unable to switch to subscription [%s] (%s): %s", subname, subid, str(e))
        return False

def get_subscriptions():
    logging.info("Retrieving subscriptions...")
    subid=[]
    cloudname=[]
    subname=[]
    try:
        # --refresh re-reads the subscription list from Azure, so subscriptions the identity
        # was given access to after 'az login' are included. Fall back to the CLI cache on failure.
        querysub='az account list --refresh --query [*].[id,cloudName,name,tenantId]'
        try:
            json_cis=query_az(querysub)
        except Exception as e:
            logging.warning("Unable to refresh subscription list from Azure (%s); using subscriptions cached at 'az login'", str(e))
            json_cis=query_az(querysub.replace(' --refresh', ''))
        if len(json_cis) == 0:
            return None
        tenants = sorted(set(s[3] for s in json_cis if len(s) > 3 and s[3]))
        logging.info("Found %d enabled subscription(s) in %d tenant(s): %s", len(json_cis), len(tenants),
                     ', '.join('%s (%s)' % (s[2], s[0]) for s in json_cis))
        #with open('subtest.txt') as f:
        #    json_cis = json.load(f)
        #iteration through Storage Account
        for i in range(len(json_cis)):
            subid.append(json_cis[i][0])
            cloudname.append(json_cis[i][1])
            subname.append(json_cis[i][2])
        return [subid,cloudname,subname]
    except Exception as e:
        logging.error('Failing ' + str(e))
        return None
