"""IP to place lookup. Uses MaxMind databases when configured.

The documentation-only address ranges (RFC 5737) map to made-up places so demos work without a licence; they can never
belong to a real visitor.
"""

import ipaddress
from functools import lru_cache
from typing import Any

from app.core.config import get_settings

_DEMO = [  # network, latitude, longitude, country, asn
    ("198.51.100.0/27", 19.076, 72.8777, "IN", 64500), ("198.51.100.32/27", 28.6139, 77.209, "IN", 64501),
    ("198.51.100.64/27", 12.9716, 77.5946, "IN", 64502), ("198.51.100.96/27", 13.0827, 80.2707, "IN", 64500),
    ("198.51.100.128/25", 22.5726, 88.3639, "IN", 64503), ("203.0.113.0/27", 55.7558, 37.6173, "RU", 64510),
    ("203.0.113.32/27", 40.7128, -74.006, "US", 64511), ("203.0.113.64/27", 52.3676, 4.9041, "NL", 64512),
    ("203.0.113.96/27", 6.5244, 3.3792, "NG", 64513), ("203.0.113.128/25", 1.3521, 103.8198, "SG", 64514),
]  # fmt: skip
_NETS = [(ipaddress.ip_network(n), lat, lon, c, asn) for n, lat, lon, c, asn in _DEMO]


@lru_cache
def _readers() -> tuple[Any, Any]:
    import maxminddb

    s = get_settings()
    return (
        maxminddb.open_database(s.geoip_city_db_path) if s.geoip_city_db_path else None,
        maxminddb.open_database(s.geoip_asn_db_path) if s.geoip_asn_db_path else None,
    )


@lru_cache(maxsize=20000)
def lookup(ip: str) -> dict[str, Any]:
    address = ipaddress.ip_address(ip)
    for network, lat, lon, country, asn in _NETS:
        if address.version == network.version and address in network:
            return {"lat": lat, "lon": lon, "country": country, "asn": asn, "source": "demo_range"}
    city_db, asn_db = _readers()
    found: dict[str, Any] = {}
    if city_db and (row := city_db.get(ip)):
        place = row.get("location", {})
        if "latitude" in place:
            found |= {"lat": place["latitude"], "lon": place["longitude"]}
        if code := row.get("country", {}).get("iso_code"):
            found["country"] = code
    if asn_db and (row := asn_db.get(ip)):
        found["asn"] = row.get("autonomous_system_number")
    return found
