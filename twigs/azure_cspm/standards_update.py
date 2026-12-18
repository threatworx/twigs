"""Regenerate standards_data.py from the regulatory compliance initiatives Microsoft publishes in Azure Policy.

    python3 -m twigs.azure_cspm.standards_update      (needs an Azure CLI login; read-only)

POLICIES links a check to the built-in policies that test the same thing. Link a policy only if a
finding of the check means that the resource does not comply with the policy. The control numbers then
follow from Microsoft's own policy-to-control mapping. Only numbers are stored, no text of the standards.
"""
import os
import re
import sys

from .az import Az
from .core import CHECKS
from . import checks  # noqa: F401

PREFIX = 'azure-cspm-'
API = '/providers/Microsoft.Authorization/policySetDefinitions/%s?api-version=2023-04-01'

# first 8 characters of the policy definition ids
POLICIES = {
    'compute-001': 'fc4d8e41 ca88aadc', 'compute-002': '06a78e20', 'compute-003': '97566dd7 1c30f9cd', 'compute-004': '97566dd7 1c30f9cd',
    'compute-005': '630c64f9', 'compute-006': '013e242c', 'compute-007': '8405fdab', 'compute-009': 'f85bf3e0 bd876905', 'compute-011': '501541f7',
    'storage-001': '404c3081', 'storage-002': 'fe83a0eb', 'storage-003': '4fa4b6c0', 'storage-004': '8c6a50c6', 'storage-005': '34c877ad',
    'keyvault-001': '12d4fa5e', 'keyvault-002': '0b60c0b2', 'keyvault-003': '1e66c121', 'keyvault-004': '55615ac9', 'keyvault-005': 'cf820ca0',
    'keyvault-006': '152b15f7', 'keyvault-007': '98728c90', 'keyvault-009': 'd8cf8476',
    'network-001': '22730e10', 'network-002': '9daedab3', 'network-003': '9daedab3', 'network-004': 'e71308d3', 'network-005': 'b6e2945c',
    'network-006': '4c3c6c5f', 'network-008': 'a7aca53f', 'network-009': '564feb30', 'network-010': '12430be1', 'network-014': '055aa869',
    'network-015': 'bd352bd5', 'network-016': '21a6bc25', 'network-017': 'b0f33259',
    'logging-001': '7796937f', 'logging-002': '1a4e592a', 'logging-004': 'c5447c04', 'logging-005': 'b954148f', 'logging-007': 'b954148f',
    'logging-010': '83a214f7 91a78b24 f8d36e2f', 'logging-011': '3b980d31', 'logging-012': 'b02aacc0',
    'defender-001': '4da35fc9', 'defender-002': '640d2586', 'defender-003': '7fe3b40f', 'defender-004': '2913021d', 'defender-005': '0e6763cc',
    'defender-006': '1c988dd6', 'defender-007': 'c3d20c29', 'defender-008': '0a9fbe0d', 'defender-009': 'adbe85b5', 'defender-011': '7926a6d1',
    'defender-012': '4f4f78b8', 'defender-014': '0b15565f', 'defender-017': '1f90fc71', 'defender-018': '6581d072', 'defender-020': '17f4b1cc 090c7b07',
    'governance-001': '4f11b553', 'governance-002': '09024ccc', 'governance-003': 'a451c1ef', 'governance-006': '339353f6 94e1c2ac',
    'sql-001': '1f314764', 'sql-002': 'abda6d70', 'sql-003': '1b8ca024', 'sql-005': '1b8ca024', 'sql-006': '32e6bbec a8793640',
    'sql-007': 'a6fb4358', 'sql-008': '17k78e20', 'sql-009': '9dfea752', 'sql-010': 'ef2a8f2a', 'sql-011': '89099bee',
    'dbflex-001': '5e1de0e3 c9299215', 'dbflex-002': '5e1de0e3 c9299215', 'dbflex-003': '5e1de0e3 c9299215', 'dbflex-004': 'e802a67a',
    'dbflex-006': 'fa498b91', 'dbflex-007': '82339799',
    'cosmos-001': '5450f5bd', 'cosmos-002': '862e97cf', 'redis-001': '22bee202',
    'appservice-001': 'a4af4a39 6d555dd1', 'appservice-002': 'f0e6e85b f9d614c5', 'appservice-003': '4d24b6d4 399b2637',
    'appservice-004': 'cb510bfd 0e60b895', 'appservice-005': '2b9ad585 0da106f2', 'appservice-008': '5744710e 0820b7b9', 'appservice-009': '95bccee9',
    'aks-001': '0e246bcf', 'aks-003': 'ac4a19c2', 'aks-007': 'fb893a29', 'aks-008': '0a15ec92', 'acr-002': 'd0793b48',
    'messaging-001': '5d4e3c65', 'ai-001': '71ef260a', 'ai-002': '037eea7a', 'ai-004': '438c38d2',
    'data-003': '56fd377d', 'data-005': '2158ddbe', 'automation-001': '3657f5a0', 'appconfig-002': '3d9f5e4c',
    'servicefabric-001': '617c02be', 'servicefabric-002': 'b54ed75b',
    'cyclecloud-004': '22730e10', 'cyclecloud-006': '22730e10', 'cyclecloud-008': '4fa4b6c0', 'cyclecloud-009': '34c877ad',
    'cyclecloud-010': '8c6a50c6', 'cyclecloud-011': 'fc4d8e41', 'cyclecloud-012': '404c3081 fe83a0eb',
}

# Mapped by ThreatWorx, not by Microsoft: the policies for multifactor authentication were retired, and the
# initiatives no longer contain a replacement.
_MFA = {'NIST CSF 2.0': 'PR.AA-03', 'SOC 2': 'CC6.1', 'ISO/IEC 27001:2022': 'A.8.5', 'HIPAA (HITRUST CSF)': '01.q',
        'NIS2 (EU 2022/2555)': 'Art. 21', 'GDPR': 'Art. 32'}
_MFA_ADMINS = dict(_MFA, **{'NIST SP 800-53 Rev. 5': 'IA-2(1)', 'PCI DSS 4.0.1': '8.4.1'})
_MFA_USERS = dict(_MFA, **{'NIST SP 800-53 Rev. 5': 'IA-2(2)', 'PCI DSS 4.0.1': '8.4.2'})
OWN = {'entra-001': _MFA_USERS, 'entra-002': _MFA_ADMINS, 'entra-017': _MFA_ADMINS, 'entra-018': _MFA_USERS}

# ISO/IEC 27001:2013 Annex A -> 2022 (correspondence table in ISO/IEC 27002:2022). Microsoft's own 2022
# initiative only refers to management clauses, its 2013 initiative to the technical controls.
ISO_2022 = {'A.6.1.2': 'A.5.3', 'A.8.2.1': 'A.5.12', 'A.9.1.2': 'A.5.15', 'A.9.2.3': 'A.8.2', 'A.9.2.4': 'A.5.17', 'A.9.2.5': 'A.5.18',
            'A.9.2.6': 'A.5.18', 'A.9.4.2': 'A.8.5', 'A.9.4.3': 'A.5.17', 'A.10.1.1': 'A.8.24', 'A.12.4.1': 'A.8.15', 'A.12.4.3': 'A.8.15',
            'A.12.4.4': 'A.8.17', 'A.12.6.1': 'A.8.8', 'A.13.1.1': 'A.8.20', 'A.13.2.1': 'A.5.14'}


def _hitrust(group):
    m = re.search(r'-(\d\d\.[a-z]+)$', group)      # hipaa-0201.09j1Organizational.124-09.j
    return m.group(1) if m else None


def _nis2(group):
    article = group.rsplit('_', 1)[-1]             # the other articles address member states and authorities
    return 'Art. ' + article if article in ('21', '23') else None


# (name shown in findings, initiative id, function: group name -> control number or None)
STANDARDS = [
    ('NIST SP 800-53 Rev. 5', '179d1daa-458f-4e47-8086-2a68d0d6c38f', lambda x: x.split('_R5_', 1)[1]),
    ('NIST CSF 2.0', '184a0e05-7b06-4a68-bbbe-13b8353bc613', lambda x: x.split('_v2.0_', 1)[1].replace('_', '-')),
    ('PCI DSS 4.0.1', 'a06d5deb-24aa-4991-9d58-fa7563154e31', lambda x: x.rsplit('_', 1)[1]),
    ('SOC 2', '4054785f-702b-4a98-9215-009cbd58b141', lambda x: x.rsplit('_', 1)[1]),
    ('ISO/IEC 27001:2022', '89c6cddc-1c73-4ac1-b19c-54d1a15a42f2', lambda x: ISO_2022[x.rsplit('_', 1)[1]]),
    ('HIPAA (HITRUST CSF)', 'a169a624-5599-4385-a696-c8d643089fab', _hitrust),
    ('NIS2 (EU 2022/2555)', '42346945-b531-41d8-9e46-f95057672e88', _nis2),
    ('GDPR', '7326812a-86a4-40c8-af7c-8945de9c4913', lambda x: 'Art. ' + x.rsplit('_', 1)[1]),
]


def _order(number):
    return [(0, int(x), '') if x.isdigit() else (1, 0, x) for x in re.findall(r'\d+|[A-Za-z]+', number)]


def build(get):
    """{check id: {standard: [numbers]}}; get(path) returns the parsed JSON of an ARM GET."""
    result, used = {}, set()
    linked = set(' '.join(POLICIES.values()).split())
    for name, set_id, number in STANDARDS:
        by_policy = {}
        for d in get(API % set_id)['properties']['policyDefinitions']:
            pol = d['policyDefinitionId'].split('/')[-1][:8]
            if pol in linked:
                by_policy.setdefault(pol, set()).update(x for x in map(number, d.get('groupNames') or []) if x)
        for cid, policies in POLICIES.items():
            found = set()
            for pol in policies.split():
                if pol in by_policy:
                    used.add(pol)
                    found |= by_policy[pol]
            if name == 'NIST CSF 2.0':     # leave out PR.AA next to PR.AA-05
                found = set(x for x in found if not any(y.startswith(x + '-') for y in found))
            if found:
                result.setdefault(PREFIX + cid, {})[name] = sorted(found, key=_order)
    for cid, controls in OWN.items():
        result[PREFIX + cid] = dict((name, [text]) for name, text in controls.items())
    return result, sorted(linked - used)


def main():
    unknown = set(PREFIX + c for c in list(POLICIES) + list(OWN)) - set(c.id for c in CHECKS)
    if unknown:
        sys.exit('Unknown checks: ' + ', '.join(sorted(unknown)))
    az = Az()
    az.init_cloud()
    result, unused = build(lambda path: az.rest('get', path))
    if unused:
        print('Policies not used by any of the standards: ' + ', '.join(unused))
    lines = ['"""Generated by standards_update.py from Azure Policy initiatives. Do not edit."""', '', 'CONTROLS = {']
    for cid in sorted(result):
        lines.append('    %r: {' % cid)
        lines += ['        %r: %r,' % (name, ', '.join(result[cid][name])) for name, _, _ in STANDARDS if name in result[cid]]
        lines.append('    },')
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'standards_data.py'), 'w') as f:
        f.write('\n'.join(lines + ['}', '']))
    print('%d checks mapped' % len(result))


if __name__ == '__main__':
    main()
