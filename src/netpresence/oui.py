"""Resolución offline del fabricante (OUI) de una MAC con la base de datos incluida en Scapy."""

from functools import lru_cache

from scapy.config import conf

from netpresence.models import is_randomized_mac, normalize_mac


@lru_cache(maxsize=4096)
def lookup_vendor(mac: str) -> str | None:
    """Retorna el fabricante registrado para el OUI de `mac` o `None` si no se puede resolver.

    Las MACs aleatorias (bit Locally Administered) carecen de OUI asignado a un fabricante. El
    resultado se almacena en caché LRU para evitar consultas repetidas en cada evento de red.
    """
    normalized = normalize_mac(mac)
    if is_randomized_mac(normalized):
        return None
    _short_name, long_name = conf.manufdb.lookup(normalized)
    vendor = str(long_name).strip()
    # Cuando el prefijo OUI no existe en la tabla interna de Scapy, `manufdb.lookup` devuelve la
    # propia cadena MAC como valor de respaldo en lugar de `None`.
    if not vendor or vendor.lower() == normalized:
        return None
    return vendor
