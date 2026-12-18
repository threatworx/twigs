"""Cross-reference from azure-cspm checks to CIS Microsoft Azure Foundations Benchmark control numbers.

Sources of the numbers:
- v3.0.0, v2.0.0 and v1.4.0: the regulatory compliance initiatives Microsoft publishes in Azure Policy
  (policy set definitions 470a962c-..., 06f19060-... and c3f5c4d9-...). They do not list every control.
- v6.0.0: Microsoft publishes none. The numbers were looked up in the open source Prowler project
  (Apache 2.0, version 5.56.0, compliance/azure/cis_6.0_azure.json) and matched to our checks one by one.

Rules for this table:
- control numbers only: no titles or other text from the benchmark
- map a check only if a finding means the control is not met, not because the topic is similar
- v1.4.0 only where none of the later versions has a matching control
"""
BENCHMARK = 'CIS Microsoft Azure Foundations Benchmark'
VERSIONS = ('v6.0.0', 'v3.0.0', 'v2.0.0', 'v1.4.0')

# check id without the 'azure-cspm-' prefix: (v6.0.0, v3.0.0, v2.0.0, v1.4.0[, note])
_MAP = {
    'compute-002': ('', '', '7.2', ''),
    'compute-003': ('', '8.11', '', ''),
    'compute-004': ('', '8.11', '', ''),
    'compute-007': ('', '8.5', '', ''),
    'compute-009': ('', '', '2.1.13', ''),
    'compute-010': ('', '', '', '7.6'),
    'storage-001': ('9.3.4', '4.1', '3.1', ''),
    'storage-002': ('9.3.6', '4.15', '3.15', ''),
    'storage-003': ('9.3.8', '', '3.7', ''),
    'storage-004': ('9.3.1.3', '', '', ''),
    'storage-005': ('9.3.2.2, 9.3.2.3', '4.7', '3.8', ''),
    'storage-006': ('9.2.1', '', '', ''),
    'storage-007': ('9.2.2', '', '', ''),
    'storage-008': ('9.3.7', '', '', ''),
    'storage-009': ('9.3.1.1', '', '', ''),
    'storage-010': ('9.2.3', '', '', ''),
    'storage-011': ('9.1.1', '', '', ''),
    'storage-012': ('9.1.2, 9.1.3', '', '', '', 'for SMB version and encryption respectively'),
    'keyvault-001': ('8.3.6', '3.3.6', '8.6', ''),
    'keyvault-002': ('8.3.5', '3.3.5', '8.5', ''),
    'keyvault-003': ('', '3.3.5', '8.5', ''),
    'keyvault-004': ('8.3.7', '', '', ''),
    'keyvault-005': ('6.1.1.4', '6.1.4', '5.1.5', ''),
    'keyvault-006': ('8.3.1, 8.3.2', '3.3.1, 3.3.2', '8.1, 8.2', '', 'which one depends on whether the vault uses Azure RBAC'),
    'keyvault-007': ('8.3.3, 8.3.4', '3.3.3, 3.3.4', '8.3, 8.4', '', 'which one depends on whether the vault uses Azure RBAC'),
    'keyvault-009': ('8.3.9', '', '8.8', ''),
    'network-001': ('7.1, 7.2', '', '6.1, 6.2', '', 'for RDP and SSH respectively'),
    'network-003': ('7.1, 7.2, 7.4', '', '6.1, 6.2', ''),
    'network-004': ('7.11', '', '', ''),
    'network-005': ('7.6', '7.6', '6.6', ''),
    'network-006': ('6.1.1.5, 6.1.1.6', '', '5.1.6', ''),
    'network-007': ('7.5, 7.8', '', '', '', 'for NSG and VNet flow logs respectively'),
    'network-008': ('8.5', '', '', ''),
    'network-009': ('7.10', '', '', ''),
    'network-012': ('7.12', '', '', ''),
    'network-016': ('7.9', '', '', ''),
    'logging-001': ('6.1.1.1', '', '', ''),
    'logging-002': ('6.1.1.2', '', '5.1.2', ''),
    'logging-004': ('6.1.2.1, 6.1.2.2', '6.2.1, 6.2.2', '5.2.1, 5.2.2', ''),
    'logging-005': ('6.1.2.3, 6.1.2.4', '', '5.2.3, 5.2.4', ''),
    'logging-007': ('6.1.2.7, 6.1.2.8', '', '5.2.7, 5.2.8', ''),
    'logging-008': ('6.1.2.9, 6.1.2.10', '', '', ''),
    'logging-009': ('6.1.2.11', '', '', ''),
    'logging-010': ('6.1.4', '', '5.4', ''),
    'logging-011': ('6.1.2.5, 6.1.2.6', '', '5.2.5, 5.2.6', '', 'for security solution changes'),
    'defender-001': ('8.1.3.1', '3.1.3.1', '2.1.1', ''),
    'defender-002': ('8.1.5.1', '3.1.5.1', '2.1.7', ''),
    'defender-003': ('8.1.7.3', '3.1.7.3', '2.1.3, 2.1.4', ''),
    'defender-004': ('8.1.6.1', '3.1.6.1', '2.1.2', ''),
    'defender-005': ('8.1.8.1', '3.1.8.1', '2.1.10', ''),
    'defender-006': ('8.1.4.1', '3.1.4.1', '2.1.8', ''),
    'defender-007': ('8.1.9.1', '3.1.9.1', '2.1.12', ''),
    'defender-008': ('8.1.7.2', '3.1.7.2', '2.1.3, 2.1.6', ''),
    'defender-009': ('8.1.7.1', '3.1.7.1', '2.1.3, 2.1.9', ''),
    'defender-011': ('8.1.2.1', '', '', ''),
    'defender-012': ('8.1.13', '', '2.1.19', ''),
    # defender-013 is not mapped: it also reports "High severity only", which the benchmark accepts
    'defender-014': ('8.1.12', '', '', ''),
    'defender-015': ('', '', '', '2.9'),
    'defender-016': ('', '', '', '2.10'),
    'defender-017': ('8.1.1.1', '', '', ''),
    'defender-018': ('8.1.7.4', '3.1.7.4', '2.1.3, 2.1.5', ''),
    'defender-019': ('8.1.15', '', '', ''),
    'governance-001': ('5.7', '', '', ''),
    'governance-002': ('5.7', '', '', ''),
    'governance-003': ('5.4', '', '1.23', ''),
    'governance-006': ('5.3.2', '', '1.5', ''),
    'governance-008': ('6.2', '', '', ''),
    'sql-001': ('', '', '4.1.4', ''),
    'sql-003': ('', '', '4.1.2', ''),
    'sql-007': ('', '5.1.1', '4.1.1', ''),
    'sql-008': ('', '5.1.5', '4.1.5', ''),
    'dbflex-003': ('', '5.2.5', '4.3.7', '', 'PostgreSQL servers only'),
    'dbflex-004': ('', '', '4.3.1, 4.4.1', '', 'for PostgreSQL and MySQL respectively'),
    'dbflex-005': ('', '', '', '4.4.2', 'MySQL servers only'),
    'cosmos-001': ('', '', '4.5.3', ''),
    'cosmos-002': ('', '', '4.5.1', ''),
    'sql-010': ('', '', '4.2.2', ''),
    'sql-011': ('', '5.1.6', '4.1.6', ''),
    'dbflex-008': ('', '', '4.3.3, 4.3.4', '', 'PostgreSQL servers only'),
    'appservice-001': ('', '9.1', '9.2', ''),
    'appservice-002': ('', '9.4', '9.3', ''),
    'appservice-003': ('', '9.3', '9.10', ''),
    'appservice-004': ('', '9.12', '', ''),
    'appservice-005': ('', '', '9.5', ''),
    'appservice-007': ('', '', '9.6, 9.7, 9.8', '', 'for PHP, Python and Java respectively'),
    'appservice-009': ('', '9.2', '9.1', ''),
    'aks-003': ('', '', '', '8.7'),
    'data-001': ('2.1.9', '', '', ''),
    'data-002': ('2.1.10', '', '', ''),
    'entra-001': ('', '', '', '1.2'),
    'entra-002': ('', '', '', '1.1'),
    'entra-006': ('', '', '', '1.13'),
    'entra-007': ('', '', '', '1.12'),
    'entra-008': ('', '', '', '1.11'),
    'entra-009': ('', '', '', '1.9'),
    'entra-017': ('5.1.3', '', '', ''),
    'entra-018': ('5.1.3', '', '', ''),
    'entra-019': ('', '', '', '1.12'),
    'cyclecloud-004': ('7.1, 7.2', '', '6.1, 6.2', '', 'only if RDP or SSH is reachable'),
    'cyclecloud-006': ('7.1, 7.2', '', '6.1, 6.2', '', 'only if RDP or SSH is reachable'),
    'cyclecloud-008': ('9.3.8', '', '3.7', ''),
    'cyclecloud-009': ('9.3.2.2, 9.3.2.3', '4.7', '3.8', ''),
    'cyclecloud-010': ('9.3.1.3', '', '', ''),
    'cyclecloud-012': ('9.3.4, 9.3.6', '4.1, 4.15', '3.1, 3.15', '', 'for plain HTTP and old TLS versions respectively'),
}
MAPPING = dict(('azure-cspm-' + k, v) for k, v in _MAP.items())


def mapping(check_id):
    """'v6.0.0: 9.3.4; v3.0.0: 4.1', or '' if no control corresponds to the check."""
    row = MAPPING.get(check_id)
    if not row:
        return ''
    text = '; '.join('%s: %s' % (version, numbers) for version, numbers in zip(VERSIONS, row) if numbers)
    return text + (' (%s)' % row[4] if len(row) > 4 else '')
