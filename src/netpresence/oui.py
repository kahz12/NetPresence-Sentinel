"""Offline MAC vendor (OUI) resolution backed by Scapy's bundled manufacturer database."""

from functools import lru_cache

from scapy.config import conf

from netpresence.models import is_randomized_mac, normalize_mac


@lru_cache(maxsize=4096)
def lookup_vendor(mac: str) -> str | None:
    """Return the registered OUI vendor for `mac`, or `None` when unresolved.

    Locally administered (randomized) MAC addresses have no IEEE-assigned OUI, so they
    short-circuit before touching Scapy's table. Results are LRU-cached because packet ingestion
    re-evaluates the same LAN hosts continuously.
    """
    normalized = normalize_mac(mac)
    if is_randomized_mac(normalized):
        return None
    _short_name, long_name = conf.manufdb.lookup(normalized)
    vendor = str(long_name).strip()
    # Scapy's `manufdb.lookup` echoes the raw MAC address back as a fallback when an OUI prefix is
    # missing from its database instead of returning `None`.
    if not vendor or vendor.lower() == normalized:
        return None
    return vendor
