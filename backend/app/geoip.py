"""
Singleton GeoIP reader using GeoLite2-City.mmdb.
Returns (country_iso, country_name, city, lat, lon) or None for private/unresolvable IPs.
"""
import ipaddress
import logging
import os
from typing import Optional

logger = logging.getLogger(__name__)

_reader = None
_MMDB_PATH = os.path.join(os.path.dirname(__file__), "..", "GeoLite2-City.mmdb")

def _get_reader():
    global _reader
    if _reader is None:
        try:
            import geoip2.database
            path = os.path.abspath(_MMDB_PATH)
            if os.path.exists(path):
                _reader = geoip2.database.Reader(path)
                logger.info(f"GeoIP reader opened: {path}")
            else:
                logger.warning(f"GeoLite2-City.mmdb not found at {path}")
        except Exception as e:
            logger.warning(f"GeoIP init failed: {e}")
    return _reader


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return True


def lookup(ip: str) -> Optional[dict]:
    """
    Returns dict with keys: country_code, country_name, city, lat, lon.
    Returns None for private IPs or lookup failures.
    """
    if not ip or _is_private(ip):
        return None
    reader = _get_reader()
    if reader is None:
        return None
    try:
        resp = reader.city(ip)
        return {
            "country_code": resp.country.iso_code or "",
            "country_name": resp.country.name or "",
            "city": resp.city.name or "",
            "lat": resp.location.latitude,
            "lon": resp.location.longitude,
        }
    except Exception:
        return None


def country_code(ip: str) -> Optional[str]:
    """Shorthand — returns just the ISO country code or None."""
    r = lookup(ip)
    return r["country_code"] if r else None


def country_name(ip: str) -> Optional[str]:
    r = lookup(ip)
    return r["country_name"] if r else None
