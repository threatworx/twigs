"""Print the Azure CSPM check catalog as Markdown (used to keep README.md in sync).

    python3 -m twigs.azure_cspm.catalog
"""
from collections import OrderedDict

from .cis import mapping
from .core import CHECKS, SEVERITY
from . import checks  # noqa: F401


def markdown():
    lines = []
    by_service = OrderedDict()
    for c in CHECKS:
        by_service.setdefault(c.service, []).append(c)
    for service, items in by_service.items():
        lines.append('### %s\n' % service)
        lines.append('| ID | Severity | Check | MCSB | CIS Azure | Needs |')
        lines.append('|---|---|---|---|---|---|')
        for c in items:
            needs = '' if c.permissions == 'Reader' else c.permissions
            lines.append('| `%s` | %s (%d) | %s | %s | %s | %s |' % (c.id, SEVERITY[c.rating], c.rating, c.title, ', '.join(c.mcsb), mapping(c.id), needs))
        lines.append('')
    return '\n'.join(lines)


if __name__ == '__main__':
    print(markdown())
