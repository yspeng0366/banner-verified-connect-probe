"""Placeholder for external evidence collection.

The library itself never performs network I/O.  Implementations that
actually probe hosts should live in a separate module/package and call
``classify_evidence`` with the gathered data.
"""

from typing import Dict, Any

def collect_evidence(target: str, *, timeout: float = 5.0) -> Dict[str, Any]:
    """Collect raw evidence for ``target``.

    This function is deliberately **not implemented** in the core shell.
    Users should provide their own collector (e.g., using sockets,
    asyncio, or external tools) and return a dictionary compatible with
    :func:`src.probe_evidence.classify_evidence`.

    Parameters
    ----------
    target: str
        IP address or hostname to probe.
    timeout: float, optional
        Connection timeout in seconds.

    Raises
    ------
    NotImplementedError
        Always, because the core library does not perform network I/O.
    """
    raise NotImplementedError(
        "Network collection is out of scope for banner-verified-connect-probe. "
        "Implement your own collector and feed the result to classify_evidence()."
    )
