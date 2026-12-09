"""Pure‑function core of banner-verified-connect-probe.

All functions are side‑effect free and perform no I/O.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

# --------------------------------------------------------------------------- #
# Default configuration
# --------------------------------------------------------------------------- #
DEFAULT_CONFIG: Dict[str, Any] = {
    # (float) Connect latency (ms) below which a fast successful connect is
    # considered suspicious.  Example value: 1.0
    "suspicious_connect_ms": 1.0,
}

# --------------------------------------------------------------------------- #
# Helper validation utilities
# --------------------------------------------------------------------------- #
_ALLOWED_ERROR_VALUES = {None, "timeout", "refused", "reset", "dns", "other"}

def _validate_evidence(evidence: Dict[str, Any]) -> None:
    if not isinstance(evidence, dict):
        raise ValueError("evidence must be a dict")

    expected_keys = {"connect_ok", "connect_ms", "banner", "tls_ok", "error"}
    extra = set(evidence) - expected_keys
    if extra:
        raise ValueError(f"unexpected evidence fields: {extra}")

    # connect_ok (strict bool: 0/1 must not slip through equality checks)
    if evidence.get("connect_ok") is not None and not isinstance(
        evidence["connect_ok"], bool
    ):
        raise ValueError("connect_ok must be bool or None")

    # connect_ms (bool is an int subclass; reject it explicitly)
    cm = evidence.get("connect_ms")
    if cm is not None:
        if isinstance(cm, bool) or not isinstance(cm, (int, float)):
            raise ValueError("connect_ms must be a number or None")
        if cm < 0:
            raise ValueError("connect_ms cannot be negative")

    # banner
    if evidence.get("banner") is not None and not isinstance(evidence["banner"], str):
        raise ValueError("banner must be str or None")

    # tls_ok
    if evidence.get("tls_ok") is not None and not isinstance(evidence["tls_ok"], bool):
        raise ValueError("tls_ok must be bool or None")

    # error
    if evidence.get("error") not in _ALLOWED_ERROR_VALUES:
        raise ValueError(f"error must be one of {_ALLOWED_ERROR_VALUES}")

def _validate_config(config: Dict[str, Any]) -> None:
    if not isinstance(config, dict):
        raise ValueError("config must be a dict")
    if "suspicious_connect_ms" not in config:
        raise ValueError("config missing 'suspicious_connect_ms'")
    val = config["suspicious_connect_ms"]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError("'suspicious_connect_ms' must be a number")
    if val < 0:
        raise ValueError("'suspicious_connect_ms' cannot be negative")

# --------------------------------------------------------------------------- #
# Core classification function
# --------------------------------------------------------------------------- #
def classify_evidence(
    evidence: Dict[str, Any],
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Classify a single piece of probe evidence.

    Parameters
    ----------
    evidence: dict
        Keys:
        - ``connect_ok`` (bool|None)
        - ``connect_ms`` (float|None)
        - ``banner`` (str|None)
        - ``tls_ok`` (bool|None)
        - ``error`` (str|None) – one of ``"timeout"``, ``"refused"``,
          ``"reset"``, ``"dns"``, ``"other"``, or ``None``.

    config: dict | None
        Optional overrides; defaults to :data:`DEFAULT_CONFIG`.

    Returns
    -------
    dict
        ``verdict`` (str), ``confidence`` (float 0‑1), ``reasons`` (list[str]).
    """
    _validate_evidence(evidence)

    cfg = DEFAULT_CONFIG if config is None else config
    _validate_config(cfg)

    # Normalise banner
    banner_raw = evidence.get("banner")
    banner = banner_raw.strip() if isinstance(banner_raw, str) else ""

    # Helper to build result
    def result(verdict: str, confidence: float, reasons: List[str]) -> Dict[str, Any]:
        return {"verdict": verdict, "confidence": confidence, "reasons": reasons}

    # ---------- Contradictory detection ----------
    error = evidence.get("error")
    connect_ok = evidence.get("connect_ok")
    tls_ok = evidence.get("tls_ok")

    contradictory = False
    contradictory_reasons: List[str] = []

    if error is not None:
        if connect_ok is True:
            contradictory = True
            contradictory_reasons.append("error present but connect_ok is True")
        if tls_ok is True:
            contradictory = True
            contradictory_reasons.append("error present but tls_ok is True")
        if banner:
            contradictory = True
            contradictory_reasons.append("error present but banner received")
    else:
        # No error, but success flags contradict each other
        if connect_ok is False and (banner or tls_ok is True):
            contradictory = True
            contradictory_reasons.append("connect_ok is False but banner/TLS data present")
        if connect_ok is None and (banner or tls_ok is True):
            # This is not contradictory; lack of connect_ok is permissible.
            pass

    if contradictory:
        return result("contradictory", 0.0, contradictory_reasons)

    # ---------- Verified TLS ----------
    if tls_ok is True:
        return result("verified_tls", 1.0, ["TLS handshake succeeded"])

    # ---------- Verified Banner ----------
    if banner:
        return result("verified_banner", 1.0, ["Banner received"])

    # ---------- Refused ----------
    if error == "refused":
        return result("refused", 1.0, ["Connection refused"])

    # ---------- Timeout ----------
    if error == "timeout":
        return result("unreachable_timeout", 1.0, ["Connection timed out"])

    # ---------- Connect‑only (untrusted) ----------
    if connect_ok is True:
        # Base confidence for a raw successful connect
        base_conf = 0.8
        reasons: List[str] = []
        cm = evidence.get("connect_ms")
        if cm is not None and cm < cfg["suspicious_connect_ms"]:
            base_conf = 0.4
            reasons.append("suspected local intercept due to fast connect")
        reasons.append("connect succeeded but no banner/TLS evidence")
        return result("connect_only_untrusted", base_conf, reasons)

    # ---------- Other probe errors (reset/dns/other) ----------
    if error is not None:
        return result(
            "insufficient_evidence", 0.0, [f"probe error without verdict: {error}"]
        )

    # ---------- Insufficient evidence ----------
    return result("insufficient_evidence", 0.0, ["No evidence available"])


# --------------------------------------------------------------------------- #
# Summarisation helper
# --------------------------------------------------------------------------- #
def summarize_verdicts(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate a list of classification results.

    Parameters
    ----------
    results: list[dict]
        Each dict must contain at least a ``verdict`` key.

    Returns
    -------
    dict
        ``counts`` – mapping verdict → int,
        ``total`` – total number of processed items,
        ``verified_ratio`` – proportion of verdicts that start with ``verified_`` (0‑1).
    """
    if not isinstance(results, list):
        raise ValueError("results must be a list")
    for idx, item in enumerate(results):
        if not isinstance(item, dict):
            raise ValueError(f"result at index {idx} is not a dict")
        if "verdict" not in item:
            raise ValueError(f"result at index {idx} missing 'verdict' key")
        if not isinstance(item["verdict"], str):
            raise ValueError(f"result at index {idx} 'verdict' must be a str")

    counts: Dict[str, int] = {}
    verified_cnt = 0
    for item in results:
        v = item["verdict"]
        counts[v] = counts.get(v, 0) + 1
        if v.startswith("verified_"):
            verified_cnt += 1

    total = len(results)
    verified_ratio = verified_cnt / total if total > 0 else 0.0

    return {
        "counts": counts,
        "total": total,
        "verified_ratio": verified_ratio,
    }
