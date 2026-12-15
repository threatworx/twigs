import sys
import re
import os
import shutil
import stat
import subprocess
import logging
import json
import tempfile
import traceback
import time

# ----------------------------------------------------------------------
# SAST Plugin Configurations
# ----------------------------------------------------------------------
sast_plugin_default = "/usr/local/bin/opengrep"
sast_plugin = shutil.which("opengrep")
if sast_plugin is None:
    sast_plugin = sast_plugin_default

slowql_plugin_default = "/usr/local/bin/slowql"
slowql_plugin = shutil.which("slowql")
if slowql_plugin is None:
    slowql_plugin = slowql_plugin_default

# ----------------------------------------------------------------------
# SlowQL Rule -> CWE & OWASP Mapping (loaded from external JSON file)
# ----------------------------------------------------------------------
SLOWQL_MAPPINGS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'slowql_rule_mappings.json')


def load_slowql_rule_mappings():
    """Loads the SlowQL rule -> CWE/OWASP mapping from the external JSON file."""
    try:
        with open(SLOWQL_MAPPINGS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        logging.error("Failed to load SlowQL rule mappings from %s: %s", SLOWQL_MAPPINGS_FILE, str(e))
        return {}


SLOWQL_RULE_MAPPINGS = load_slowql_rule_mappings()


# ----------------------------------------------------------------------
# Opengrep Helper Functions (Original Unaltered Logic)
# ----------------------------------------------------------------------
def get_rating(severity):
    if severity == 'ERROR':
        return '4'
    if severity == 'WARNING':
        return '3'
    return '1'

def get_description(result):
    desc = result['extra']['message']
    if 'fix' in result['extra']:
        desc = desc + '\n' + 'Suggested fix: ' + result['extra']['fix']
    if 'metadata' in result['extra']:
        if 'cwe' in result['extra']['metadata']:
            if isinstance(result['extra']['metadata']['cwe'], list):
                desc = desc + '\n' + 'CWE: ' + ",".join(result['extra']['metadata']['cwe'])
            else:
                desc = desc + '\n' + 'CWE: ' + result['extra']['metadata']['cwe']
        if 'owasp' in result['extra']['metadata']:
            owasp = result['extra']['metadata']['owasp']
            if isinstance(owasp, list):
                desc = desc + '\n' + 'OWASP: ' + owasp[0]
            else:
                desc = desc + '\n' + 'OWASP: ' + owasp
        if 'references' in result['extra']['metadata']:
            for ref in result['extra']['metadata']['references']:
                desc = desc + '\n' + ref
    return desc


# ----------------------------------------------------------------------
# SlowQL Helper Functions for SQL Code
# ----------------------------------------------------------------------
def get_slowql_rating(severity):
    """Maps SlowQL severity levels to twigs rating scale ('4'=Critical/High, '3'=Medium, '1'=Low)."""
    if not severity:
        return '1'
    sev = str(severity).upper()
    if sev in ('ERROR', 'CRITICAL', 'HIGH', '5', '4'):
        return '4'
    if sev in ('WARNING', 'WARN', 'MEDIUM', '3'):
        return '3'
    return '1'

def get_slowql_cwe(rule_meta):
    """Returns the first CWE as 'CWE-ID: CWE Name', or '' if the rule has no CWE mapping."""
    cwe_list = rule_meta.get('cwe') or []
    if not cwe_list:
        return ''
    cwe_names = rule_meta.get('cwe_names') or []
    if cwe_names and cwe_names[0]:
        return f"{cwe_list[0]}: {cwe_names[0]}"
    return cwe_list[0]

def get_slowql_description(result, rule_meta):
    """Builds description text for a SlowQL finding including fix, CWE, and OWASP."""
    rule_name = result.get('rule_id') or result.get('Rules') or 'SQL_ISSUE'
    desc = result.get('message') or result.get('description') or rule_name

    suggestion = result.get('suggestion') or result.get('fix')
    if suggestion:
        if not isinstance(suggestion, str):
            # SlowQL may return the fix as a dict
            suggestion = json.dumps(suggestion)
        desc = desc + '\n' + 'Suggested fix: ' + suggestion

    cwe = get_slowql_cwe(rule_meta)
    if cwe:
        desc = desc + '\n' + 'CWE: ' + cwe

    owasp = rule_meta.get('owasp')
    if owasp:
        desc = desc + '\n' + 'OWASP: ' + owasp

    return desc

def has_sql_files(base_path):
    """Detects whether target directory contains any SQL files (.sql)."""
    for root, _, files in os.walk(base_path):
        for file in files:
            if file.lower().endswith('.sql'):
                return True
    return False

def run_slowql_sast(args, path, base_path):
    """Executes SlowQL static analysis for SQL files."""
    sql_findings = []
    if not os.access(slowql_plugin, os.X_OK):
        logging.warning("SlowQL SAST plugin CLI not found or not executable: %s", slowql_plugin)
        return sql_findings

    with tempfile.TemporaryDirectory() as temp_dir:
        cmd = [
            slowql_plugin,
            "--export", "json",
            "--out", temp_dir
        ]

        if getattr(args, 'sql_dialect', None):
            cmd.extend(["--dialect", args.sql_dialect])

        cmd.append(base_path)

        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            logging.info("SlowQL SAST plugin execution completed")
            logging.debug("SlowQL command: %s", " ".join(cmd))
            logging.debug("SlowQL exit code: %s, output: %s", proc.returncode, proc.stdout)
        except Exception as e:
            logging.error("Error executing SlowQL SAST plugin CLI: %s", str(e))
            return sql_findings

        json_files = [os.path.join(temp_dir, f) for f in os.listdir(temp_dir) if f.endswith('.json')]
        if not json_files:
            logging.debug("No SlowQL JSON output files generated in %s", temp_dir)
            return sql_findings

        clean_base = os.path.abspath(base_path)

        for jf in json_files:
            try:
                with open(jf, 'r', encoding='utf-8') as f:
                    results = json.load(f)
            except Exception as ex:
                logging.error("Failed to read SlowQL JSON file %s: %s", jf, str(ex))
                continue

            # SlowQL JSON exports into the "issues" key
            items = []
            if isinstance(results, dict):
                items = results.get('issues') or results.get('findings') or results.get('rules') or []
            elif isinstance(results, list):
                items = results

            for r in items:
                if not isinstance(r, dict):
                    continue

                finding = {}
                rule_name = r.get('rule_id') or r.get('Rules') or 'SQL_ISSUE'
                rule_meta = SLOWQL_RULE_MAPPINGS.get(str(rule_name).upper(), {})

                finding['issue_id'] = f"SlowQL.{rule_name}"
                finding['rating'] = get_slowql_rating(r.get('severity'))

                # SlowQL nests file and line inside the "location" object
                loc = r.get('location', {}) if isinstance(r.get('location'), dict) else {}
                raw_path = loc.get('file') or r.get('file', '')
                abs_file = os.path.abspath(raw_path) if os.path.isabs(raw_path) else os.path.abspath(os.path.join(clean_base, raw_path))
                if abs_file.startswith(clean_base):
                    rel_path = abs_file[len(clean_base):].lstrip('/\\')
                else:
                    rel_path = raw_path.replace(base_path, '').lstrip('/\\')
                finding['filename'] = rel_path

                if getattr(args, 'no_code', False):
                    finding['code_snippet'] = ''
                else:
                    finding['code_snippet'] = r.get('snippet') or r.get('sql') or ''

                try:
                    line_start = int(loc.get('line', r.get('line', 1)))
                except (ValueError, TypeError):
                    line_start = 1

                try:
                    line_end = int(loc.get('end_line') or line_start)
                except (ValueError, TypeError):
                    line_end = line_start

                finding['lineno_start'] = line_start
                finding['lineno_end'] = line_end
                finding['description'] = get_slowql_description(r, rule_meta)
                finding['type'] = 'SAST'

                # Populate primary CWE (ID + name, same format as description) and OWASP
                # fields for ThreatWorx tracking. SlowQL findings never carry cwe/owasp
                # themselves, so these come only from the mapping file.
                finding['cwe'] = get_slowql_cwe(rule_meta)
                finding['owasp'] = rule_meta.get('owasp') or ''

                sql_findings.append(finding)

    logging.info("Parsed %d SlowQL SQL findings", len(sql_findings))
    return sql_findings


# ----------------------------------------------------------------------
# Main SAST Orchestration Entry Point
# ----------------------------------------------------------------------
def run_sast(args, path, base_path):
    findings = []

    # 1. Run Standard Opengrep SAST Scan for General Application Code
    if not os.access(sast_plugin, os.X_OK):
        logging.warning('SAST plugin CLI not found: %s', sast_plugin)
    else:
        params = " -q --json --config=r/all '" + base_path + "'"
        cmdarr = [sast_plugin + " " + params]
        sast_issues = None
        try:
            out = subprocess.check_output(cmdarr, shell=True)
            sast_issues = json.loads(out)
            logging.info("SAST plugin CLI [opengrep] checks completed")

            results = sast_issues.get('results', [])
            for r in results:
                finding = {}
                finding['issue_id'] = r['check_id']
                finding['rating'] = get_rating(r['extra']['severity'])
                finding['filename'] = r['path'].replace(base_path, '')[1:]
                if getattr(args, 'no_code', False):
                    finding['code_snippet'] = ''
                else:
                    finding['code_snippet'] = r['extra'].get('lines', '')
                finding['lineno_start'] = r['start']['line']
                finding['lineno_end'] = r['end']['line']
                finding['description'] = get_description(r)
                finding['type'] = 'SAST'
                finding['cwe'] = ''
                finding['owasp'] = ''
                if 'metadata' in r.get('extra', {}):
                    if 'cwe' in r['extra']['metadata']:
                        if isinstance(r['extra']['metadata']['cwe'], list):
                            finding['cwe'] = r['extra']['metadata']['cwe'][0]
                        else:
                            finding['cwe'] = r['extra']['metadata']['cwe']
                    if 'owasp' in r['extra']['metadata']:
                        owasp = r['extra']['metadata']['owasp']
                        if isinstance(owasp, list):
                            finding['owasp'] = owasp[0]
                        else:
                            finding['owasp'] = owasp
                findings.append(finding)
        except subprocess.CalledProcessError as e:
            logging.error("Error running SAST plugin CLI [opengrep]")
            logging.debug("[opengrep] command: %s", cmdarr[0])
            logging.debug("Output of [opengrep]: %s", e.output)

    # 2. Run SlowQL Static Analysis if SQL Files are Present
    if has_sql_files(base_path):
        logging.info("SQL files detected in '%s'. Executing SlowQL scan...", base_path)
        sql_findings = run_slowql_sast(args, path, base_path)
        findings.extend(sql_findings)

    logging.info("Total SAST findings combined (Opengrep + SlowQL): %d", len(findings))
    return findings
