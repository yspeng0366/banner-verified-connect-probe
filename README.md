# banner-verified-connect-probe

**Zero‑dependency, pure‑Python (≥3.10) library for offline classification of network‑probe evidence.**

## Background

In many sandbox, CI, or corporate proxy environments a TCP `connect()` call can be intercepted locally.  
Even if the target IP/port does **not exist**, the operating system may instantly return success (0 ms).  
Consequently, a successful `connect()` does **not** guarantee that the remote service is reachable.

Only when a **banner**, a **real response**, or a **TLS handshake** is observed can we be confident that the endpoint truly responded.

## Why `connect()`‑only results are untrusted

| Situation | Observation | Verdict |
|-----------|-------------|---------|
| Real service listening | `connect()` succeeds, banner/TLS received | **Verified** |
| Local intercept (sandbox, proxy) | `connect()` succeeds instantly, no further data | **Untrusted** |
| Service down | `connect()` fails, error `"refused"` / `"timeout"` | **Unreachable** |
| Mis‑configured evidence | Contradictory fields (e.g., `error` present but `connect_ok=True`) | **Contradictory** |

The library **does not** perform any network I/O. It only classifies evidence supplied by the caller.

## Evidence Classification

The core function `classify_evidence()` returns a dictionary:

```python
{
    "verdict": "<verdict>",
    "confidence": 0.0 .. 1.0,
    "reasons": ["human‑readable explanations"]
}
```

### Verdicts

| Verdict                         | Meaning |
|--------------------------------|---------|
| `verified_tls`                 | TLS handshake succeeded (`tls_ok=True`). |
| `verified_banner`              | Non‑empty banner string received. |
| `connect_only_untrusted`       | `connect_ok=True` but **no** banner/TLS. May be a local intercept. |
| `refused`                      | Connection was actively refused (`error="refused"`). |
| `unreachable_timeout`          | Connection timed out (`error="timeout"`). |
| `contradictory`                | Evidence fields contradict each other (e.g., error present together with success). |
| `insufficient_evidence`        | No usable evidence at all. |

### Confidence tweaks

* If `connect_ms` is *faster* than the configurable threshold (`suspicious_connect_ms`, default **1.0 ms**) **and** no banner/TLS is present, the confidence for `connect_only_untrusted` is reduced (default **0.4**).  
  The reason list will contain `"suspected local intercept due to fast connect"`.

## Usage Example

```python
from src.probe_evidence import classify_evidence

evidence = {
    "connect_ok": True,
    "connect_ms": 0.8,
    "banner": None,
    "tls_ok": None,
    "error": None,
}

result = classify_evidence(evidence)
print(result)
# {
#   "verdict": "connect_only_untrusted",
#   "confidence": 0.4,
#   "reasons": ["suspected local intercept due to fast connect"]
# }
```

> **Note:** The library never initiates network traffic. You must gather the raw evidence (e.g., via a separate scanner) and feed it to `classify_evidence()`.

## Example IP Addresses

All sample IPs used in documentation and tests belong to the **RFC 5737** documentation ranges and **never resolve to real hosts**:

* `192.0.2.0/24`
* `198.51.100.0/24`
* `203.0.113.0/24`

## Configuration

Copy `config.example.yaml` to `config.yaml` and adjust thresholds if needed. The file is optional; defaults are built‑in.

## License

MIT – see the `LICENSE` file.

## Disclaimer

`banner-verified-connect-probe` is **not** a port scanner or vulnerability tool. It is a *pure classification* library intended for offline analysis of already‑collected evidence.
