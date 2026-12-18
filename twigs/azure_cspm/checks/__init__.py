"""Azure CSPM check packs. Importing this package registers every check."""
from . import storage, keyvault, network, logging_monitoring, defender, governance, compute, cost  # noqa: F401  phase 1
from . import databases, appservice, containers, messaging  # noqa: F401  phase 2
from . import ai, backup, data, entra  # noqa: F401  phase 3
from . import platform  # noqa: F401
from . import cyclecloud  # noqa: F401
from . import threat, spend  # noqa: F401
